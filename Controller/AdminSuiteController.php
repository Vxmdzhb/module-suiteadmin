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
use AstrX\Pagination\Pagination;
use AstrX\Admin\AdminPermission;

/**
 * Suite status / control panel (/admin-suite).
 *
 * A read-mostly AstrX ADMIN page that surfaces the health + a few key metrics of
 * the four standalone astrx-suite engines (gitweb, onioncrawler, websearch,
 * torrentds), and submits onion seeds to onioncrawler's `POST /add`.
 * ADMIN-only, gated with the same AdminPermission::ACCESS the admin section
 * root uses; taking things out of an index needs AdminPermission::BAN_CREATE.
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
 *
 * Further views (`?view=`) list what the engines hold and take things out:
 * `onion` (every onion host, and one host's pages: remove a host or a page,
 * which holds at once even while a crawl runs; needs the crawler's token),
 * `onion_seeds` (the crawl's seed file, and the seeds queued), `onion_removed`
 * (what was taken out, to allow again) and `torrents` (the torrent index,
 * newest first: remove a torrent for good).
 */
final class AdminSuiteController extends AbstractController
{
    private const FORM = 'admin_suite';
    private const array VIEWS = ['', 'web', 'web_removed', 'onion', 'onion_seeds', 'onion_removed', 'torrents'];
    private const int PER_PAGE = 50;
    private const array ONION_STATES = ['active', 'blocked', 'trapped', 'dead'];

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
            $posted = $this->prg->pull($prgToken) ?? [];
            $show = $this->processPost($posted);
            $back = $show !== null ? $this->urlGen->toPage($pageId, ['mirror_host' => $show]) : $this->backTo($posted, $selfUrl);
            Response::redirect($back)->send()->drainTo($this->collector);
            exit;
        }

        $view = self::queryStr($this->request, 'view');
        $view = in_array($view, self::VIEWS, true) ? $view : '';
        $this->tabs($view);
        $this->setLabels();
        $this->ctx->set('prg_id',     $this->prg->createId($selfUrl));
        $this->ctx->set('csrf_token', $this->csrf->generate(self::FORM));
        $this->ctx->set('self_url', $selfUrl);
        if ($view !== '') {
            match ($view) {
                'web', 'onion'  => $this->indexView($view),
                'onion_seeds'   => $this->onionSeedsView(),
                'web_removed', 'onion_removed' => $this->removedView($view === 'web_removed' ? 'web' : 'onion'),
                default         => $this->torrentsView(),
            };
            return $this->ok();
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

        return $this->ok();
    }

    /** The links between the views. */
    private function tabs(string $view): void
    {
        $tabs = [];
        foreach (self::VIEWS as $v) {
            $key = $v === '' ? 'status' : $v;
            $tabs[] = ['url' => $this->viewUrl($v), 'label' => $this->t->t('suiteadmin.view.' . $key), 'current' => $v === $view];
            $this->ctx->set('view_' . $key, $v === $view);
        }
        $this->ctx->set('view_tabs', $tabs);
        $this->ctx->set('view_index', $view === 'web' || $view === 'onion');
        $this->ctx->set('view_removed', $view === 'web_removed' || $view === 'onion_removed');
    }

    /**
     * This page in one view; the arguments go through the URL generator.
     *
     * @param array<string,string|int> $args
     */
    private function viewUrl(string $view, array $args = []): string
    {
        $args = array_filter($args, static fn(string|int $v): bool => $v !== '' && $v !== 0 && $v !== 1);
        return $this->urlGen->toPage($this->page->resolvedUrlId($this->t), ($view !== '' ? ['view' => $view] : []) + $args);
    }

    /**
     * Where a form of a view goes back to, rebuilt from the posted view, host,
     * filter and page (never a posted URL).
     *
     * @param array<string,mixed> $posted
     */
    private function backTo(array $posted, string $selfUrl): string
    {
        $view = self::mStr($posted, 'back_view', '');
        if ($view === '' || !in_array($view, self::VIEWS, true)) {
            return $selfUrl;
        }
        $host = self::mStr($posted, 'back_host', '');
        $state = self::mStr($posted, 'back_state', '');
        return $this->viewUrl($view, [
            'host'  => $view === 'web' ? SuiteAdminClient::webHost($host) : (SuiteAdminClient::onionHost($host) ?? ''),
            'show'  => self::mStr($posted, 'back_show', '') === 'pages' ? 'pages' : '',
            'state' => in_array($state, self::ONION_STATES, true) ? $state : '',
            'q'     => mb_substr(trim(self::mStr($posted, 'back_q', '')), 0, 200),
            'p'     => max(1, min(10000, self::mInt($posted, 'back_page', 1))),
        ]);
    }

    /**
     * The paging links and summary of a listing.
     *
     * @param array<string,string|int> $args
     */
    private function paging(string $view, array $args, int $page, int $total, string $summaryKey): void
    {
        $pages = max(1, (int) ceil($total / self::PER_PAGE));
        $this->ctx->set('list_summary', $this->t->t($summaryKey, [
            'count' => number_format($total), 'page' => (string) min($page, $pages), 'pages' => (string) $pages,
        ]));
        $this->ctx->set('list_pager', Pagination::pagerFor($page, $pages,
            fn(int $p): string => $this->viewUrl($view, $args + ['p' => $p])));
    }

    /**
     * The web or the onion index: every site, all their pages together, or
     * one site's pages; each site and page can be taken out.
     */
    private function indexView(string $engine): void
    {
        $onion = $engine === 'onion';
        $rawHost = self::queryStr($this->request, 'host');
        $host  = $onion ? (SuiteAdminClient::onionHost($rawHost) ?? '') : SuiteAdminClient::webHost($rawHost);
        $all   = $host === '' && self::queryStr($this->request, 'show') === 'pages';
        $q     = mb_substr(trim(self::queryStr($this->request, 'q')), 0, 100);
        $state = $onion ? self::queryStr($this->request, 'state') : '';
        $state = in_array($state, self::ONION_STATES, true) ? $state : '';
        $sort  = !$onion && self::queryStr($this->request, 'sort') === 'host' ? 'host' : 'pages';
        $page  = max(1, min(10000, self::queryInt($this->request, 'p', 1)));
        $canRemove = $this->gate->can(AdminPermission::BAN_CREATE) && (!$onion || $this->config->onioncrawlerAdminToken() !== '');
        $when = static fn(int $t): string => $t > 0 ? gmdate('Y-m-d H:i', $t) : '—';

        $this->ctx->set('idx_engine', $engine);
        $this->ctx->set('idx_onion', $onion);
        $this->ctx->set('idx_heading', $this->t->t($onion ? 'suiteadmin.onion.heading' : 'suiteadmin.web.heading'));
        $this->ctx->set('idx_intro', $this->t->t($onion ? 'suiteadmin.onion.intro' : 'suiteadmin.web.intro'));
        $this->ctx->set('idx_host', $host);
        $this->ctx->set('idx_of_host', $host !== '');
        $this->ctx->set('idx_all', $all);
        $this->ctx->set('idx_pages_mode', $host !== '' || $all);
        $this->ctx->set('idx_sites_mode', $host === '' && !$all);
        $this->ctx->set('idx_q', $q);
        $this->ctx->set('idx_sort_host', $sort === 'host');
        $this->ctx->set('idx_sites_url', $this->viewUrl($engine));
        $this->ctx->set('idx_all_pages_url', $this->viewUrl($engine, ['show' => 'pages']));
        $this->ctx->set('can_remove', $canRemove);
        $this->ctx->set('needs_token', $onion && $this->config->onioncrawlerAdminToken() === '');
        $this->ctx->set('back_view', $engine);
        $this->ctx->set('back_host', $host);
        $this->ctx->set('back_show', $all ? 'pages' : '');
        $this->ctx->set('back_state', $state);
        $this->ctx->set('back_q', $q);
        $this->ctx->set('back_page', $page);
        $states = [];
        foreach (['', ...self::ONION_STATES] as $st) {
            $states[] = ['value' => $st, 'label' => $this->t->t('suiteadmin.onion.state.' . ($st === '' ? 'all' : $st)), 'selected' => $st === $state];
        }
        $this->ctx->set('onion_states', $states);

        if ($host !== '' || $all) {
            $r = $onion ? $this->client->onionPages($host, $q, $page, self::PER_PAGE) : $this->client->webPages($host, $q, $page, self::PER_PAGE);
            $rows = [];
            foreach ($r['pages'] as $p) {
                $rows[] = [
                    'url' => $p['url'], 'href' => $onion ? '' : SuiteAdminClient::safeHref($p['url']), 'has_href' => !$onion,
                    'title' => $p['title'] !== '' ? $p['title'] : '—', 'site' => $p['host'],
                    'site_url' => $p['host'] !== '' ? $this->viewUrl($engine, ['host' => $p['host']]) : '',
                    'fetched' => $when($p['fetched_at']), 'status' => $p['status'] > 0 ? (string) $p['status'] : '—',
                    'removable' => $canRemove && ($onion ? SuiteAdminClient::onionUrl($p['url']) !== null : SuiteAdminClient::safeHref($p['url']) !== '#'),
                ];
            }
            $this->ctx->set('page_rows', $rows);
            $this->ctx->set('has_page_rows', $rows !== []);
            $this->paging($engine, ['host' => $host, 'show' => $all ? 'pages' : '', 'q' => $q], $page, $r['total'], 'suiteadmin.list.n_pages');
        } else {
            $rows = [];
            if ($onion) {
                $r = $this->client->onionHosts($q, $state, 'pages', $page, self::PER_PAGE);
                foreach ($r['hosts'] as $h) {
                    $rows[] = [
                        'host' => $h['host'], 'title' => $h['title'] !== '' ? $h['title'] : '—', 'pages' => $h['pages'],
                        'state' => $this->t->t('suiteadmin.onion.state.' . (in_array($h['state'], self::ONION_STATES, true) ? $h['state'] : 'active'))
                                   . ($h['reason'] !== '' ? ' (' . $h['reason'] . ')' : ''),
                        'up' => $this->t->t($h['up'] ? 'suiteadmin.up' : 'suiteadmin.down'),
                        'fetched' => $when($h['last_ok']),
                        'pages_url' => $this->viewUrl('onion', ['host' => $h['host']]),
                        'removable' => $canRemove && $h['state'] !== 'blocked' && SuiteAdminClient::onionHost($h['host']) !== null,
                    ];
                }
                $total = $r['total'];
            } else {
                $r = $this->client->webHosts($q, $sort, $page, self::PER_PAGE);
                foreach ($r['hosts'] as $h) {
                    $rows[] = [
                        'host' => $h['host'], 'title' => $h['title'] !== '' ? $h['title'] : '—', 'pages' => $h['pages'],
                        'fetched' => $when($h['last_fetched']),
                        'pages_url' => $this->viewUrl('web', ['host' => $h['host']]),
                        'removable' => $canRemove,
                    ];
                }
                $total = $r['total'];
            }
            $this->ctx->set('host_rows', $rows);
            $this->ctx->set('has_host_rows', $rows !== []);
            $this->paging($engine, ['q' => $q, 'state' => $state, 'sort' => $sort === 'host' ? 'host' : ''], $page, $total,
                $onion ? 'suiteadmin.list.n_hosts' : 'suiteadmin.list.n_sites');
        }
        $this->ctx->set('engine_down', !$r['ok']);
    }

    /** The crawl's seed file, and what was queued as a seed. */
    private function onionSeedsView(): void
    {
        $page = max(1, min(10000, self::queryInt($this->request, 'p', 1)));
        $r = $this->client->onionSeeds($page, self::PER_PAGE);
        $when = static fn(int $t): string => $t > 0 ? gmdate('Y-m-d H:i', $t) : '—';
        $this->ctx->set('engine_down', !$r['ok']);
        $this->ctx->set('seed_file', $r['file']);
        $seeds = array_map(static fn(string $u): array => ['url' => $u], $r['seeds']);
        $this->ctx->set('seed_rows', $seeds);
        $this->ctx->set('has_seed_rows', $seeds !== []);
        $this->ctx->set('seed_count', count($seeds));
        $queued = array_map(fn(array $q): array => [
            'url' => $q['url'], 'when' => $when($q['enqueued_at']),
            'status' => $this->t->t('suiteadmin.onion.seed_status.' . (in_array($q['status'], ['queued', 'leased', 'done', 'error'], true) ? $q['status'] : 'queued')),
            'error' => $q['error'], 'has_error' => $q['error'] !== '',
        ], $r['queued']);
        $this->ctx->set('queued_rows', $queued);
        $this->ctx->set('has_queued_rows', $queued !== []);
        $this->paging('onion_seeds', [], $page, $r['queued_total'], 'suiteadmin.list.n_queued');
    }

    /** What was taken out of the web or the onion index, to allow again. */
    private function removedView(string $engine): void
    {
        $onion = $engine === 'onion';
        $r = $onion ? $this->client->onionRemoved() : $this->client->webRemoved();
        $canRemove = $this->gate->can(AdminPermission::BAN_CREATE) && (!$onion || $this->config->onioncrawlerAdminToken() !== '');
        $this->ctx->set('engine_down', !$r['ok']);
        $this->ctx->set('can_remove', $canRemove);
        $this->ctx->set('needs_token', $onion && $this->config->onioncrawlerAdminToken() === '');
        $this->ctx->set('idx_engine', $engine);
        $this->ctx->set('back_view', $engine . '_removed');
        $this->ctx->set('rm_heading', $this->t->t($onion ? 'suiteadmin.onion.removed.heading' : 'suiteadmin.web.removed.heading'));
        $this->ctx->set('rm_intro', $this->t->t($onion ? 'suiteadmin.onion.removed.intro' : 'suiteadmin.web.removed.intro'));
        $this->ctx->set('lbl_removed_hosts', $this->t->t($onion ? 'suiteadmin.onion.removed.hosts' : 'suiteadmin.web.removed.hosts'));
        $hosts = array_map(static fn(string $h): array => ['value' => $h], $r['hosts']);
        $urls  = array_map(static fn(string $u): array => ['value' => $u], $r['urls']);
        $this->ctx->set('removed_hosts', $hosts);
        $this->ctx->set('removed_urls', $urls);
        $this->ctx->set('has_removed_hosts', $hosts !== []);
        $this->ctx->set('has_removed_urls', $urls !== []);
        $this->ctx->set('has_removed', $hosts !== [] || $urls !== []);
    }

    /** The torrent index, newest first; each torrent can be taken out. */
    private function torrentsView(): void
    {
        $q    = mb_substr(trim(self::queryStr($this->request, 'q')), 0, 200);
        $page = max(1, min(10000, self::queryInt($this->request, 'p', 1)));
        $r = $this->client->torrents($q, $page, self::PER_PAGE);
        $this->ctx->set('engine_down', !$r['ok']);
        $this->ctx->set('torrent_q', $q);
        $this->ctx->set('back_q', $q);
        $this->ctx->set('back_page', $page);
        $this->ctx->set('can_remove', $this->gate->can(AdminPermission::BAN_CREATE));
        $rows = array_map(static fn(array $t): array => [
            'infohash' => $t['infohash'], 'name' => $t['name'] !== '' ? $t['name'] : '—', 'category' => $t['category'],
            'files' => $t['files'], 'size' => self::humanSize($t['size']),
        ], $r['torrents']);
        $this->ctx->set('torrent_rows', $rows);
        $this->ctx->set('has_torrent_rows', $rows !== []);
        $removed = $this->client->removedTorrents();
        $this->ctx->set('removed_torrents', count($removed['infohashes']));
        $this->paging('torrents', ['q' => $q], $page, $r['total'], 'suiteadmin.list.n_torrents');
    }

    private static function humanSize(int $bytes): string
    {
        $units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
        $v = (float) $bytes;
        $i = 0;
        while ($v >= 1024 && $i < count($units) - 1) {
            $v /= 1024;
            $i++;
        }
        return ($i === 0 ? (string) $bytes : number_format($v, 1)) . ' ' . $units[$i];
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
            'onion_seed_add', 'onion_seed_remove' => $this->onionSeedFile($posted, self::mStr($posted, 'action', '') === 'onion_seed_add'),
            'onion_remove_host', 'onion_remove_url', 'onion_allow_host', 'onion_allow_url',
            'web_remove_host', 'web_remove_url', 'web_allow_host', 'web_allow_url' => $this->indexRemove($posted),
            'torrent_remove' => $this->torrentRemove($posted),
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
     * Add an address to the crawl's seed file, or take one out.
     *
     * @param array<string,mixed> $posted
     */
    private function onionSeedFile(array $posted, bool $add): null
    {
        $urls = $add ? self::seedLines(self::mStr($posted, 'urls', '')) : [self::mStr($posted, 'url', '')];
        if ($urls === [] || count($urls) > SuiteAdminClient::MAX_SEEDS) {
            $this->flash->set('error', $this->t->t('suiteadmin.seed.empty'));
            return null;
        }
        $done = 0;
        $last = 'unchanged';
        foreach ($urls as $u) {
            $last = $this->client->onionSeedFile($u, $add);
            if ($last === 'done') {
                $done++;
            } elseif ($last !== 'unchanged' && $last !== 'invalid') {
                break;
            }
        }
        $key = match (true) {
            $done > 0               => $add ? 'suiteadmin.seedfile.added' : 'suiteadmin.seedfile.removed',
            $last === 'unchanged'   => $add ? 'suiteadmin.seedfile.already' : 'suiteadmin.seedfile.not_there',
            $last === 'invalid'     => 'suiteadmin.seedfile.invalid',
            $last === 'no_file'     => 'suiteadmin.seedfile.no_file',
            $last === 'too_big'     => 'suiteadmin.seedfile.too_big',
            $last === 'forbidden'   => 'suiteadmin.seed.forbidden',
            $last === 'unreachable' => 'suiteadmin.seed.unreachable',
            default                 => 'suiteadmin.seed.error',
        };
        $this->flash->set($done > 0 ? 'success' : 'error', $this->t->t($key, ['count' => $done]));
        if ($done > 0) {
            $this->audit->log($add ? 'suite.onion_seedfile_add' : 'suite.onion_seedfile_remove', 'onioncrawler', 'count=' . $done)
                ->drainTo($this->collector);
        }
        return null;
    }

    /**
     * Take a site or a page out of the web or the onion index, or allow it
     * again: `{web|onion}_{remove|allow}_{host|url}`.
     *
     * @param array<string,mixed> $posted
     */
    private function indexRemove(array $posted): null
    {
        if ($this->gate->cannot(AdminPermission::BAN_CREATE)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return null;
        }
        $action = self::mStr($posted, 'action', '');
        $onion  = str_starts_with($action, 'onion_');
        $remove = str_contains($action, '_remove_');
        $kind   = str_ends_with($action, '_host') ? 'host' : 'url';
        $value  = trim(self::mStr($posted, 'value', ''));
        if ($onion) {
            $r = $this->client->onionRemove($kind, $value, $remove);
            $status = $r['status'];
            $count  = $r['pages'];
        } else {
            $r = $this->client->webRemove($kind, $value, $remove);
            $status = $r['status'];
            $count  = $r['seeds'];
        }
        if ($status !== 'done') {
            $this->flash->set('error', $onion ? $this->failure($status) : $this->t->t(match ($status) {
                'invalid'     => 'suiteadmin.web.invalid',
                'unreachable' => 'suiteadmin.web.unreachable',
                default       => 'suiteadmin.web.error',
            }));
            return null;
        }
        $this->flash->set('success', $this->t->t(match (true) {
            $onion && $remove && $kind === 'host' => 'suiteadmin.onion.removed_host',
            $onion && $remove                     => 'suiteadmin.onion.removed_url',
            $remove && $kind === 'host'           => 'suiteadmin.web.removed_host',
            $remove                               => 'suiteadmin.web.removed_url',
            default                               => 'suiteadmin.onion.allowed',
        }, ['pages' => $count, 'seeds' => $count]));
        $engine = $onion ? 'onion' : 'web';
        $this->audit->log($remove ? "suite.{$engine}_remove" : "suite.{$engine}_allow", $kind === 'host' ? $value : $engine,
            $kind . ' ' . mb_substr($value, 0, 300) . ' count=' . $count)->drainTo($this->collector);
        return null;
    }

    /**
     * Take a torrent out of the index for good.
     *
     * @param array<string,mixed> $posted
     */
    private function torrentRemove(array $posted): null
    {
        if ($this->gate->cannot(AdminPermission::BAN_CREATE)) {
            $this->flash->set('error', $this->t->t('admin.forbidden'));
            return null;
        }
        $ih = self::mStr($posted, 'infohash', '');
        $status = $this->client->removeTorrent($ih);
        $this->flash->set($status === 'done' ? 'success' : 'error', $this->t->t(match ($status) {
            'done'        => 'suiteadmin.torrents.removed',
            'invalid'     => 'suiteadmin.torrents.invalid',
            'unreachable' => 'suiteadmin.torrents.unreachable',
            default       => 'suiteadmin.torrents.error',
        }));
        if ($status === 'done') {
            $this->audit->log('suite.torrent_remove', SuiteAdminClient::infohash($ih) ?? '')->drainTo($this->collector);
        }
        return null;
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
            'lbl_engine_down' => 'suiteadmin.list.engine_down',
            'lbl_filter'      => 'suiteadmin.list.filter',
            'lbl_state'       => 'suiteadmin.list.state',
            'lbl_show'        => 'suiteadmin.list.show',
            'lbl_none_here'   => 'suiteadmin.list.none',
            'lbl_onion_token' => 'suiteadmin.onion.need_token',
            'col_state'       => 'suiteadmin.onion.col.state',
            'col_pages'       => 'suiteadmin.onion.col.pages',
            'col_site'        => 'suiteadmin.index.col.site',
            'col_title'       => 'suiteadmin.index.col.title',
            'lbl_show_what'   => 'suiteadmin.index.show_what',
            'lbl_mode_sites'  => 'suiteadmin.index.mode_sites',
            'lbl_mode_pages'  => 'suiteadmin.index.mode_pages',
            'lbl_mode_site'   => 'suiteadmin.index.mode_site',
            'lbl_sort'        => 'suiteadmin.index.sort',
            'lbl_sort_pages'  => 'suiteadmin.index.sort_pages',
            'lbl_sort_host'   => 'suiteadmin.index.sort_host',
            'col_page'        => 'suiteadmin.onion.col.page',
            'col_fetched'     => 'suiteadmin.onion.col.fetched',
            'col_http'        => 'suiteadmin.onion.col.http',
            'lbl_show_pages'  => 'suiteadmin.onion.show_pages',
            'lbl_remove_host' => 'suiteadmin.onion.remove_host',
            'lbl_remove_page' => 'suiteadmin.onion.remove_page',
            'lbl_seedfile_heading' => 'suiteadmin.seedfile.heading',
            'lbl_seedfile_intro'   => 'suiteadmin.seedfile.intro',
            'lbl_seedfile_none'    => 'suiteadmin.seedfile.none',
            'lbl_seedfile_missing' => 'suiteadmin.seedfile.missing',
            'lbl_seedfile_add'     => 'suiteadmin.seedfile.add',
            'lbl_seedfile_add_hint' => 'suiteadmin.seedfile.add_hint',
            'lbl_seedfile_add_go'  => 'suiteadmin.seedfile.add_go',
            'lbl_seedfile_remove'  => 'suiteadmin.seedfile.remove',
            'lbl_queued_heading'   => 'suiteadmin.seedfile.queued',
            'lbl_queued_intro'     => 'suiteadmin.seedfile.queued_intro',
            'col_when'        => 'suiteadmin.seedfile.col.when',
            'lbl_removed_none'  => 'suiteadmin.onion.removed.none',
            'lbl_removed_hosts' => 'suiteadmin.onion.removed.hosts',
            'lbl_removed_urls'  => 'suiteadmin.onion.removed.urls',
            'lbl_allow'         => 'suiteadmin.onion.removed.allow',
            'lbl_torrents_heading' => 'suiteadmin.torrents.heading',
            'lbl_torrents_intro' => 'suiteadmin.torrents.intro',
            'lbl_torrents_removed' => 'suiteadmin.torrents.removed_count',
            'col_name'        => 'suiteadmin.torrents.col.name',
            'col_category'    => 'suiteadmin.torrents.col.category',
            'col_size'        => 'suiteadmin.torrents.col.size',
            'col_files'       => 'suiteadmin.torrents.col.files',
            'col_infohash'    => 'suiteadmin.torrents.col.infohash',
            'lbl_torrent_remove' => 'suiteadmin.torrents.remove',
        ] as $ctxKey => $tKey) {
            $this->ctx->set($ctxKey, $this->t->t($tKey));
        }
    }
}
