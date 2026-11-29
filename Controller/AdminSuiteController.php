<?php
declare(strict_types=1);

namespace AstrX\SuiteAdmin\Controller;

use AstrX\Admin\AuditLogger;
use AstrX\Auth\Gate;
use AstrX\Csrf\CsrfHandler;
use AstrX\Http\Request;
use AstrX\Routing\UrlGenerator;
use AstrX\Page\Page;
use AstrX\Http\Response;
use AstrX\I18n\Translator;
use AstrX\Result\DiagnosticsCollector;
use AstrX\Result\Result;
use AstrX\Session\FlashBag;
use AstrX\Session\PrgHandler;
use AstrX\SuiteAdmin\SuiteAdminClient;
use AstrX\Template\TemplateVars;
use AstrX\Kernel\AbstractController;
use AstrX\Admin\AdminPermission;

/**
 * Suite status / control panel (/admin-suite).
 *
 * A read-mostly AstrX ADMIN page that surfaces the health + a few key metrics of
 * the four standalone astrx-suite engines (gitweb, onioncrawler, websearch,
 * torrentds), and exposes the ONE control action any of them offers: submitting
 * an onion seed to onioncrawler's `GET/POST /add`. Every engine has NO other
 * write endpoint, so the rest of the panel is deliberately display-only (see the
 * README). ADMIN-only, gated with the same AdminPermission::ACCESS the admin
 * section root uses.
 *
 * Seeded with file_name 'admin_suite' as a child of the admin root, so the
 * reflection router resolves it to THIS class and the template resolves to
 * resources/template/admin/admin_suite.html. All HTTP to the engines, tolerant
 * Prometheus/JSON parsing and sanitisation happen in SuiteAdminClient; this
 * controller only gates, translates, runs the CSRF-protected PRG seed form and
 * shapes the view model. A down backend can never 500 the page — the client
 * degrades every failure to a friendly DOWN row.
 */
final class AdminSuiteController extends AbstractController
{
    private const FORM = 'admin_suite';

    public function __construct(
        DiagnosticsCollector                    $collector,
        private readonly TemplateVars $ctx,
        private readonly Page                   $page,
        private readonly UrlGenerator           $urlGen,
        private readonly Request                $request,
        private readonly Gate                   $gate,
        private readonly Translator             $t,
        private readonly FlashBag               $flash,
        private readonly CsrfHandler            $csrf,
        private readonly PrgHandler             $prg,
        private readonly AuditLogger            $audit,
        private readonly SuiteAdminClient       $client,
    ) {
        parent::__construct($collector);
    }

    /** @return Result<mixed> */
    public function handle(): Result
    {
        $this->t->load('SuiteAdmin');

        if ($this->gate->cannot(AdminPermission::ACCESS)) {
            http_response_code(403);
            $this->ctx->set('admin_forbidden', true);
            $this->ctx->set('forbidden_message', $this->t->t('admin.forbidden'));
            return $this->ok();
        }

        $selfUrl  = $this->urlGen->toPage($this->page->resolvedUrlId($this->t));
        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $this->processPost($this->prg->pull($prgToken) ?? []);
            Response::redirect($selfUrl)->send()->drainTo($this->collector);
            exit;
        }

        // ── Status panel (live probe of all four engines) ──────────────────────
        $engines = [];
        foreach ($this->client->statuses() as $e) {
            $engines[] = [
                'name'         => $e['name'],
                'label'        => $e['label'],
                'up'           => $e['up'],
                'status_label' => $e['up'] ? $this->t->t('suiteadmin.up') : $this->t->t('suiteadmin.down'),
                'latency'      => $e['latency_ms'] !== null ? (string) $e['latency_ms'] . ' ms' : '—',
                'health_path'  => $e['health_path'] !== '' ? $e['health_path'] : '—',
                'error'        => $e['error'],
                'has_error'    => $e['error'] !== '',
                'metrics'      => $e['metrics'],
                'display_only' => $e['control'] === '',
                'control_note' => $e['control'] === 'onion_seed'
                    ? $this->t->t('suiteadmin.control.onion_seed')
                    : $this->t->t('suiteadmin.control.none'),
            ];
        }
        $this->ctx->set('engines', $engines);

        $this->setLabels();
        $this->ctx->set('prg_id',     $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token', $this->csrf->generate(self::FORM));

        return $this->ok();
    }

    /** @param array<string,mixed> $posted */
    private function processPost(array $posted): void
    {
        $csrfResult = $this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''));
        if (!$csrfResult->isOk()) {
            $csrfResult->drainTo($this->collector);
            return;
        }

        if (self::mStr($posted, 'action', '') !== 'add_seed') {
            return;
        }

        $seeds = self::seedLines(self::mStr($posted, 'onion_seeds', ''));
        if ($seeds === []) {
            $this->flash->set('error', $this->t->t('suiteadmin.seed.empty'));
            return;
        }
        if (count($seeds) > SuiteAdminClient::MAX_SEEDS) {
            $this->flash->set('error', $this->t->t('suiteadmin.seed.too_many', ['max' => SuiteAdminClient::MAX_SEEDS]));
            return;
        }

        $res = $this->client->submitOnionSeeds($seeds);
        // A failed request says why in one message. Never echo the untrusted
        // seeds back into a message.
        if ($res['status'] !== 'done') {
            $key = match ($res['status']) {
                'forbidden'    => 'suiteadmin.seed.forbidden',
                'unreachable'  => 'suiteadmin.seed.unreachable',
                'rate_limited' => 'suiteadmin.seed.rate_limited',
                'busy'         => 'suiteadmin.seed.busy',
                'queue_full'   => 'suiteadmin.seed.queue_full',
                default        => 'suiteadmin.seed.error',
            };
            $this->flash->set('error', $this->t->t($key));
            $this->audit->log('suite.onion_seed', 'onioncrawler', $res['status'])->drainTo($this->collector);
            return;
        }

        // A done request says what happened to the seeds, by outcome.
        $parts = [];
        foreach ([
            'ok_count' => 'suiteadmin.seed.n_queued',
            'dup'      => 'suiteadmin.seed.n_duplicate',
            'blocked'  => 'suiteadmin.seed.n_blocked',
            'invalid'  => 'suiteadmin.seed.n_invalid',
            'capped'   => 'suiteadmin.seed.n_capped',
            'skipped'  => 'suiteadmin.seed.n_skipped',
        ] as $field => $key) {
            if ($res[$field] > 0) {
                $parts[] = $this->t->t($key, ['count' => $res[$field]]);
            }
        }
        if ($res['ok_count'] > 0 && $res['queued_for_crawl']) {
            $parts[] = $this->t->t('suiteadmin.seed.during_crawl');
        }
        $type = match (true) {
            $res['ok_count'] > 0                                        => 'success',
            $res['blocked'] + $res['invalid'] + $res['capped'] > 0      => 'error',
            default                                                     => 'notice',
        };
        $this->flash->set($type, $parts === [] ? $this->t->t('suiteadmin.seed.error') : implode(' ', $parts));
        $this->audit->log('suite.onion_seed', 'onioncrawler', sprintf(
            'queued=%d dup=%d blocked=%d invalid=%d capped=%d skipped=%d',
            $res['ok_count'], $res['dup'], $res['blocked'], $res['invalid'], $res['capped'], $res['skipped'],
        ))->drainTo($this->collector);
    }

    /**
     * The seeds in the textarea: one per line, trimmed, blank lines and
     * `#` comments dropped, each once.
     *
     * @return list<string>
     */
    private static function seedLines(string $text): array
    {
        $seeds = [];
        foreach (preg_split('/\R/u', $text) ?: [] as $line) {
            $line = trim($line);
            if ($line !== '' && !str_starts_with($line, '#')) {
                $seeds[$line] = true;
            }
        }
        return array_map('strval', array_keys($seeds));
    }

    private function setLabels(): void
    {
        foreach ([
            'suite_heading'   => 'suiteadmin.heading',
            'suite_intro'     => 'suiteadmin.intro',
            'col_engine'      => 'suiteadmin.col.engine',
            'col_status'      => 'suiteadmin.col.status',
            'col_latency'     => 'suiteadmin.col.latency',
            'col_health'      => 'suiteadmin.col.health',
            'col_metrics'     => 'suiteadmin.col.metrics',
            'col_control'     => 'suiteadmin.col.control',
            'seed_heading'    => 'suiteadmin.seed.heading',
            'seed_intro'      => 'suiteadmin.seed.intro',
            'seed_label'      => 'suiteadmin.seed.label',
            'seed_submit'     => 'suiteadmin.seed.submit',
            'seed_hint'       => 'suiteadmin.seed.hint',
        ] as $ctxKey => $tKey) {
            $this->ctx->set($ctxKey, $this->t->t($tKey));
        }
    }
}
