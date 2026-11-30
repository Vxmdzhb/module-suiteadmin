<?php
declare(strict_types=1);

namespace AstrX\SuiteAdmin\Controller;

use AstrX\Admin\AuditLogger;
use AstrX\Auth\Gate;
use AstrX\Config\ConfigWriter;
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
use AstrX\SuiteAdmin\SuiteAdminConfig;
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
 *
 * Onion mirror sets: the crawler groups a site's addresses and flags copies
 * the site doesn't list. The page looks a host's set up, lists the sets with
 * clones and the contested ones, and, with the crawler's admin token saved
 * here, takes a whole set down (every address deleted from the index and
 * blocked; needs the ban permission, a reason, and goes in the audit log) or
 * pins the real site of a contested set.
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
        private readonly SuiteAdminConfig       $config,
        private readonly ConfigWriter           $writer,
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

        $pageId   = $this->page->resolvedUrlId($this->t);
        $selfUrl  = $this->urlGen->toPage($pageId);
        $prgToken = $this->request->query()->get($this->prg->tokenQueryKey());
        if (is_string($prgToken) && $prgToken !== '') {
            $show = $this->processPost($this->prg->pull($prgToken) ?? []);
            $back = $show !== null ? $this->urlGen->toPage($pageId, ['mirror_host' => $show]) : $selfUrl;
            Response::redirect($back)->send()->drainTo($this->collector);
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

        $this->ctx->set('lookup_action', $selfUrl);
        $this->mirrorView();

        $this->setLabels();
        $this->ctx->set('prg_id',     $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token', $this->csrf->generate(self::FORM));

        return $this->ok();
    }

    /**
     * Run a posted form. Returns the onion host to show after the redirect,
     * for the mirror-set forms.
     *
     * @param array<string,mixed> $posted
     */
    private function processPost(array $posted): ?string
    {
        $csrfResult = $this->csrf->verify(self::FORM, self::mStr($posted, '_csrf', ''));
        if (!$csrfResult->isOk()) {
            $csrfResult->drainTo($this->collector);
            return null;
        }

        return match (self::mStr($posted, 'action', '')) {
            'add_seed'     => $this->addSeeds($posted),
            'mirror_token' => $this->saveToken($posted),
            'takedown'     => $this->takedown($posted, true),
            'remove_host'  => $this->takedown($posted, false),
            'pin', 'unpin' => $this->pin($posted, self::mStr($posted, 'action', '') === 'pin'),
            default        => null,
        };
    }

    /** @param array<string,mixed> $posted */
    private function addSeeds(array $posted): null
    {
        $seeds = self::seedLines(self::mStr($posted, 'onion_seeds', ''));
        if ($seeds === []) {
            $this->flash->set('error', $this->t->t('suiteadmin.seed.empty'));
            return null;
        }
        if (count($seeds) > SuiteAdminClient::MAX_SEEDS) {
            $this->flash->set('error', $this->t->t('suiteadmin.seed.too_many', ['max' => SuiteAdminClient::MAX_SEEDS]));
            return null;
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
            return null;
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
        return null;
    }

    /**
     * Save the crawler's admin token: a new one when typed, cleared when
     * asked, otherwise the saved one stays.
     *
     * @param array<string,mixed> $posted
     */
    private function saveToken(array $posted): null
    {
        if ($this->gate->cannot(AdminPermission::CONFIG_SYSTEM)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return null;
        }
        $token = trim(self::mStr($posted, 'admin_token'));
        if (self::mBool($posted, 'clear_token')) {
            $token = '';
        } elseif ($token === '') {
            return null;
        } elseif (strlen($token) < 16 || preg_match('/^[\x21-\x7e]+$/', $token) !== 1) {
            $this->flash->set('error', $this->t->t('suiteadmin.mirrors.bad_token'));
            return null;
        }
        $r = $this->writer->write('SuiteAdmin', ['SuiteAdminConfig' => ['onioncrawler_admin_token' => $token]]);
        $r->drainTo($this->collector);
        if ($r->isOk()) {
            $this->flash->set('success', $this->t->t('admin.config.saved'));
            $this->audit->log('config.save', 'SuiteAdmin.config.php', 'onioncrawler_admin_token')->drainTo($this->collector);
        }
        return null;
    }

    /**
     * Take a whole mirror set down (`$wholeSet`), or one address of it: every
     * address taken deleted from the index and blocked for good.
     *
     * @param array<string,mixed> $posted
     */
    private function takedown(array $posted, bool $wholeSet): ?string
    {
        $host = SuiteAdminClient::onionHost(self::mStr($posted, 'host'));
        if ($this->gate->cannot(AdminPermission::BAN_CREATE)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return $host;
        }
        $reason = trim(self::mStr($posted, 'reason'));
        if ($host === null) {
            $this->flash->set('error', $this->t->t('suiteadmin.mirrors.bad_host'));
            return null;
        }
        if ($reason === '' || !self::mBool($posted, 'confirm')) {
            $this->flash->set('error', $this->t->t('suiteadmin.mirrors.need_confirm'));
            return $host;
        }
        $reason = mb_substr(preg_replace('/\s+/u', ' ', $reason) ?? '', 0, 300);
        // after one address goes, show the set it leaves
        $show = $wholeSet ? $host : ($this->client->mirrorSet($host)['set']['primary'] ?? $host);
        $res  = $wholeSet ? $this->client->purgeMirrorSet($host) : $this->client->purgeHost($host);
        if ($res['status'] !== 'done') {
            $this->flash->set('error', $this->failure($res['status']));
            return $host;
        }
        $this->flash->set('success', $this->t->t('suiteadmin.mirrors.taken_down', [
            'hosts' => count($res['hosts']),
            'pages' => $res['pages'],
        ]));
        $this->audit->log($wholeSet ? 'suite.onion_takedown' : 'suite.onion_remove', $host, sprintf(
            'addresses=%d pages=%d reason=%s hosts=%s',
            count($res['hosts']),
            $res['pages'],
            $reason,
            implode(',', $res['hosts']),
        ))->drainTo($this->collector);
        return $show === $host ? $host : $show;
    }

    /**
     * Pin (or unpin) the real site of a contested set.
     *
     * @param array<string,mixed> $posted
     */
    private function pin(array $posted, bool $on): ?string
    {
        $host = SuiteAdminClient::onionHost(self::mStr($posted, 'host'));
        if ($this->gate->cannot(AdminPermission::BAN_CREATE)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return $host;
        }
        if ($host === null) {
            $this->flash->set('error', $this->t->t('suiteadmin.mirrors.bad_host'));
            return null;
        }
        $status = $this->client->pinMirrorRoot($host, $on);
        if ($status !== 'done') {
            $this->flash->set('error', $this->failure($status));
            return $host;
        }
        $this->flash->set('success', $this->t->t($on ? 'suiteadmin.mirrors.pinned' : 'suiteadmin.mirrors.unpinned'));
        $this->audit->log($on ? 'suite.onion_pin' : 'suite.onion_unpin', $host)->drainTo($this->collector);
        return $host;
    }

    private function failure(string $status): string
    {
        return $this->t->t(match ($status) {
            'no_token'    => 'suiteadmin.mirrors.no_token',
            'forbidden'   => 'suiteadmin.mirrors.forbidden',
            'unreachable' => 'suiteadmin.seed.unreachable',
            'busy'        => 'suiteadmin.seed.busy',
            'invalid'     => 'suiteadmin.mirrors.bad_host',
            default       => 'suiteadmin.mirrors.error',
        });
    }

    /** The mirror-set section: a looked-up set and the two lists. */
    private function mirrorView(): void
    {
        $canAct   = $this->gate->can(AdminPermission::BAN_CREATE);
        $hasToken = $this->config->onioncrawlerAdminToken() !== '';
        $raw      = $this->request->query()->get('mirror_host');
        $typed    = is_string($raw) ? trim($raw) : '';
        $host     = SuiteAdminClient::onionHost($typed);

        $this->ctx->set('mirror_query', $typed);
        $this->ctx->set('has_token', $hasToken);
        $this->ctx->set('can_config', $this->gate->can(AdminPermission::CONFIG_SYSTEM));
        $this->ctx->set('mirror_looked_up', $typed !== '');
        $this->ctx->set('mirror_bad_host', $typed !== '' && $host === null);
        $this->ctx->set('mirror_unavailable', false);
        $this->ctx->set('mirror_none', false);
        $this->ctx->set('mirror_set', []);

        if ($host !== null) {
            $res = $this->client->mirrorSet($host);
            if (!$res['ok']) {
                $this->ctx->set('mirror_unavailable', true);
            } elseif ($res['set'] === null) {
                $this->ctx->set('mirror_none', true);
            } else {
                $set = $res['set'];
                $this->ctx->set('mirror_set', [[
                    'host'          => $host,
                    'primary'       => $set['primary'],
                    'kind_note'     => $this->t->t($set['declared'] ? 'suiteadmin.mirrors.declared' : 'suiteadmin.mirrors.undeclared'),
                    'contested'     => $set['contested'],
                    'pinned'        => $set['pinned'],
                    'members'       => $this->memberRows($set['members'], $canAct && $hasToken),
                    // clones first, so the form starts on the likely target
                    'remove_options' => $this->memberRows(array_values(array_merge(
                        array_filter($set['members'], static fn(array $m): bool => $m['status'] === 'clone'),
                        array_filter($set['members'], static fn(array $m): bool => $m['status'] !== 'clone'),
                    )), false),
                    'can_takedown'  => $canAct && $hasToken,
                    'count'         => count($set['members']),
                ]]);
            }
        }

        foreach (['clones', 'contested'] as $filter) {
            $list = $this->client->mirrorSets($filter, 15);
            $rows = [];
            foreach ($list['sets'] as $set) {
                $rows[] = [
                    'primary' => $set['primary'],
                    'url'     => $this->urlGen->toPage($this->page->resolvedUrlId($this->t), ['mirror_host' => $set['primary']]),
                    'size'    => count($set['members']),
                    'clones'  => $set['clones'],
                ];
            }
            $this->ctx->set('mirror_' . $filter, $rows);
            $this->ctx->set('has_mirror_' . $filter, $rows !== []);
            $this->ctx->set('mirror_' . $filter . '_total', $list['total']);
        }
    }

    /**
     * @param list<array{host:string, status:string, up:bool, last_ok:?int, listed_by:int, publishes_list:bool, pinned:bool}> $members
     * @return list<array<string,mixed>>
     */
    private function memberRows(array $members, bool $canAct): array
    {
        $rows = [];
        foreach ($members as $m) {
            $rows[] = [
                'host'       => $m['host'],
                'status'     => $this->t->t('suiteadmin.mirrors.status.' . $m['status']),
                'is_clone'   => $m['status'] === 'clone',
                'up'         => $this->t->t($m['up'] ? 'suiteadmin.up' : 'suiteadmin.down'),
                'last_ok'    => $m['last_ok'] !== null ? gmdate('Y-m-d H:i', $m['last_ok']) . ' UTC' : '—',
                'listed_by'  => $m['listed_by'],
                'list'       => $m['publishes_list'] ? $this->t->t('suiteadmin.mirrors.yes') : '—',
                'can_pin'    => $canAct,
                'pinned'     => $m['pinned'],
            ];
        }
        return $rows;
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
            'mirrors_heading' => 'suiteadmin.mirrors.heading',
            'mirrors_intro'   => 'suiteadmin.mirrors.intro',
            'lbl_lookup'      => 'suiteadmin.mirrors.lookup',
            'lbl_lookup_go'   => 'suiteadmin.mirrors.lookup_go',
            'lbl_bad_host'    => 'suiteadmin.mirrors.bad_host',
            'lbl_unavailable' => 'suiteadmin.mirrors.unavailable',
            'lbl_none'        => 'suiteadmin.mirrors.none',
            'lbl_primary'     => 'suiteadmin.mirrors.primary',
            'lbl_contested'   => 'suiteadmin.mirrors.contested',
            'lbl_pinned_note' => 'suiteadmin.mirrors.pinned_note',
            'col_address'     => 'suiteadmin.mirrors.col.address',
            'col_role'        => 'suiteadmin.mirrors.col.role',
            'col_up'          => 'suiteadmin.mirrors.col.up',
            'col_last_ok'     => 'suiteadmin.mirrors.col.last_ok',
            'col_listed_by'   => 'suiteadmin.mirrors.col.listed_by',
            'col_list'        => 'suiteadmin.mirrors.col.list',
            'lbl_pin'         => 'suiteadmin.mirrors.pin',
            'lbl_unpin'       => 'suiteadmin.mirrors.unpin',
            'lbl_remove'      => 'suiteadmin.mirrors.remove',
            'lbl_remove_intro' => 'suiteadmin.mirrors.remove_intro',
            'lbl_remove_go'   => 'suiteadmin.mirrors.remove_go',
            'lbl_confirm_one' => 'suiteadmin.mirrors.confirm_one',
            'lbl_takedown'    => 'suiteadmin.mirrors.takedown',
            'lbl_takedown_intro' => 'suiteadmin.mirrors.takedown_intro',
            'lbl_reason'      => 'suiteadmin.mirrors.reason',
            'lbl_confirm'     => 'suiteadmin.mirrors.confirm',
            'lbl_takedown_go' => 'suiteadmin.mirrors.takedown_go',
            'lbl_no_token'    => 'suiteadmin.mirrors.no_token',
            'lbl_with_clones' => 'suiteadmin.mirrors.with_clones',
            'lbl_contested_list' => 'suiteadmin.mirrors.contested_list',
            'lbl_list_empty'  => 'suiteadmin.mirrors.list_empty',
            'lbl_addresses'   => 'suiteadmin.mirrors.addresses',
            'lbl_clones'      => 'suiteadmin.mirrors.clones',
            'lbl_token'       => 'suiteadmin.mirrors.token',
            'lbl_token_hint'  => 'suiteadmin.mirrors.token_hint',
            'lbl_token_set'   => 'suiteadmin.mirrors.token_set',
            'lbl_token_unset' => 'suiteadmin.mirrors.token_unset',
            'lbl_clear_token' => 'suiteadmin.mirrors.clear_token',
            'lbl_save'        => 'suiteadmin.mirrors.save',
        ] as $ctxKey => $tKey) {
            $this->ctx->set($ctxKey, $this->t->t($tKey));
        }
    }
}
