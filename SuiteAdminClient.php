<?php
declare(strict_types=1);

namespace AstrX\SuiteAdmin;

/**
 * The suite status bridge: a zero-dependency HTTP client that probes the four
 * astrx-suite engines for liveness + a few key metrics, and submits an onion
 * seed to onioncrawler's control endpoint. No curl, no Composer — plain stream
 * wrappers with a short timeout.
 *
 * SECURITY MODEL
 * --------------
 *   * Every target host + scheme comes only from {@see SuiteAdminConfig}
 *     (operator-trusted, normalised to an http(s) origin). Only fixed,
 *     code-controlled paths are ever appended (`/health`, `/healthz`,
 *     `/metrics`, `/api/stats`, `/add`, and the mirror-set paths below). The
 *     onion seed is a POST BODY field, never spliced into a URL. No user-supplied bytes reach the host/scheme.
 *     No SSRF surface.
 *   * Redirects are never followed (`follow_location: 0`) and bodies are capped
 *     at {@see MAX_BODY}, so a hostile or huge endpoint cannot make the panel
 *     chase a redirect off-box or buffer unbounded data.
 *   * Every network failure is swallowed (`@` on the transport call keeps the
 *     warning out of AstrX's error mask, where it would otherwise become an
 *     HTTP 500) and surfaces as a friendly DOWN card — never a crash.
 *   * Metric NAMES + values come from an untrusted backend body. Metric VALUES
 *     are coerced to finite floats (NaN/Inf dropped); metric NAMES are passed to
 *     the template only from the operator-configured allow-list here, and every
 *     value is rendered through plain `{{ }}` (HTML-escaped) regardless.
 *
 * This class has NO AstrX dependencies beyond {@see SuiteAdminConfig}, so it can
 * be exercised in isolation (see tests/suite_bridge_test.php).
 *
 * MIRROR SETS: the onion crawler groups the addresses of one site into a
 * mirror set and flags copies the site doesn't list (likely phishing clones).
 * {@see mirrorSet()} and {@see mirrorSets()} read them; {@see purgeMirrorSet()}
 * and {@see pinMirrorRoot()} act on them with the crawler's admin token. A host
 * goes in a form body or a query value only after {@see onionHost()} has
 * reduced it to a v3 onion address, so nothing else reaches the engine.
 *
 * @phpstan-type MirrorMember array{host:string, status:string, up:bool, last_ok:?int, listed_by:int, publishes_list:bool, pinned:bool}
 * @phpstan-type MirrorSet array{primary:string, declared:bool, pinned:bool, contested:bool, clones:int, members:list<MirrorMember>}
 * @phpstan-type SeedOutcome array{ok:bool, status:string, http_status:int, ok_count:int, dup:int, blocked:int, invalid:int, capped:int, skipped:int, queued_for_crawl:bool}
 */
final class SuiteAdminClient
{
    /** Seconds the index views wait for the web engine. */
    private const float INDEX_TIMEOUT = 10.0;

    /** Hard cap on a health/metrics/response body (defensive; metrics are tiny). */
    private const int MAX_BODY = 1 << 20; // 1 MiB

    /** Liveness fallbacks tried (in order) after each engine's configured path. */
    private const array HEALTH_FALLBACKS = ['/healthz', '/health', '/stats', '/api/stats', '/'];

    public function __construct(private readonly SuiteAdminConfig $config) {}

    /**
     * Probe all four engines and return one render-ready status row each.
     *
     * Each engine is asked first at its own liveness route: /health for
     * gitweb, the onion crawler and torrentds (JSON), /healthz for websearch
     * (a plain "ok"). The fallbacks only matter for an engine of another
     * version.
     *
     * @return list<array{
     *   name:string, label:string, up:bool, latency_ms:?float, health_path:string,
     *   error:string, control:string,
     *   metrics: list<array{key:string, value:string, present:bool}>
     * }>
     */
    public function statuses(): array
    {
        return [
            $this->probeEngine(
                'gitweb', 'Read-only git web viewer',
                $this->config->gitwebBaseUrl(), '/health', '/metrics',
                ['gitweb_requests_total', 'gitweb_requests_in_flight', 'gitweb_uptime_seconds'],
                '' // display-only: gitweb exposes no control endpoint
            ),
            $this->probeEngine(
                'onioncrawler', 'Onion search / crawler',
                $this->config->onioncrawlerBaseUrl(), '/health', '/metrics',
                ['onioncrawler_pages', 'onioncrawler_hosts', 'onioncrawler_frontier_queued'],
                'onion_seed' // POST /add is wired below
            ),
            $this->probeEngine(
                'websearch', 'Clear-web search',
                $this->config->websearchBaseUrl(), '/healthz', '/metrics',
                ['websearch_docs', 'websearch_hosts', 'websearch_searches_total'],
                ''
            ),
            $this->probeEngine(
                'torrentds', 'Torrent DHT indexer',
                // /api/stats is JSON on purpose — exercises the JSON metrics parser.
                $this->config->torrentdsBaseUrl(), '/health', '/api/stats',
                ['torrents', 'pending', 'total_size'],
                ''
            ),
        ];
    }

    /**
     * Probe one engine: tolerant liveness (configured path + fallbacks, any 2xx
     * is UP) then a bounded metrics fetch parsed as Prometheus text OR JSON.
     * Never throws — any transport failure becomes a DOWN row.
     *
     * @param list<string> $metricKeys
     * @return array{name:string, label:string, up:bool, latency_ms:?float, health_path:string, error:string, control:string, metrics: list<array{key:string, value:string, present:bool}>}
     */
    public function probeEngine(
        string $name,
        string $label,
        string $baseUrl,
        string $healthPath,
        string $metricsPath,
        array  $metricKeys,
        string $control,
    ): array {
        [$up, $latency, $path, $error] = $this->checkHealth($baseUrl, $healthPath);

        /** @var array<string,float> $metrics */
        $metrics = [];
        if ($up) {
            $resp = $this->request($baseUrl . $metricsPath, 'GET', null, null, (float) $this->config->timeoutSeconds());
            if ($resp !== null && $resp['status'] >= 200 && $resp['status'] < 300) {
                $metrics = self::parseMetrics($resp['body'], $resp['content_type']);
            }
        }

        $surfaced = [];
        foreach ($metricKeys as $key) {
            $present  = array_key_exists($key, $metrics);
            $surfaced[] = [
                'key'     => $key,
                'value'   => $present ? self::formatNumber($metrics[$key]) : '—',
                'present' => $present,
            ];
        }

        return [
            'name'        => $name,
            'label'       => $label,
            'up'          => $up,
            'latency_ms'  => $latency,
            'health_path' => $path,
            'error'       => $error,
            'control'     => $control,
            'metrics'     => $surfaced,
        ];
    }

    /**
     * Liveness within a single timeout budget across the configured path + a few
     * known fallbacks. A refused/timed-out connection is a fast DOWN; a non-2xx
     * status just means "try the next path".
     *
     * @return array{0:bool, 1:?float, 2:string, 3:string}  [up, latency_ms, path, error]
     */
    private function checkHealth(string $baseUrl, string $healthPath): array
    {
        $candidates = [];
        foreach (array_merge([$healthPath], self::HEALTH_FALLBACKS) as $p) {
            if ($p !== '' && !in_array($p, $candidates, true)) {
                $candidates[] = $p;
            }
        }

        $budget   = (float) $this->config->timeoutSeconds();
        $deadline = microtime(true) + $budget;
        $lastErr  = 'unreachable';

        foreach ($candidates as $path) {
            $remaining = $deadline - microtime(true);
            if ($remaining <= 0.05) {
                break;
            }
            $t0   = microtime(true);
            $resp = $this->request($baseUrl . $path, 'GET', null, null, min($budget, $remaining));
            if ($resp === null) {
                // Transport failure (refused/timeout/DNS) — not going to get
                // better on another path against the same host.
                return [false, null, '', 'unreachable'];
            }
            if ($resp['status'] >= 200 && $resp['status'] < 300) {
                $latency = round((microtime(true) - $t0) * 1000.0, 2);
                return [true, $latency, $path, ''];
            }
            $lastErr = 'http ' . $resp['status'];
        }

        return [false, null, '', $lastErr];
    }

    /** The most seeds onioncrawler takes in one public `/add`. */
    public const int MAX_SEEDS = 100;

    /**
     * Submit onion seed URLs to onioncrawler's `POST /add` control endpoint
     * (the one control action any suite engine exposes), as form-encoded POST
     * BODY fields, never spliced into a URL.
     *
     * `status` says what happened to the request as a whole:
     *   done          the engine answered with its per-seed counts
     *   empty         nothing to send
     *   unreachable   no answer
     *   forbidden     /add needs a token or public submission (401/403)
     *   rate_limited  too many submissions in a row (429)
     *   busy          the store is being written; retry (503)
     *   queue_full    the engine's waiting list is full until the crawl takes it in (503)
     *   error         anything else
     * With `done`, the counts say what happened to each seed, and
     * `queued_for_crawl` that a running crawl holds the store and will take the
     * queued ones in during this run (onioncrawler answers 202).
     *
     * @param list<string> $seeds
     * @return SeedOutcome
     */
    public function submitOnionSeeds(array $seeds): array
    {
        $seeds = array_values(array_filter(array_map('trim', $seeds), static fn (string $s): bool => $s !== ''));
        if ($seeds === []) {
            return self::outcome('empty');
        }

        $body = implode('&', array_map(static fn (string $s): string => 'url=' . rawurlencode($s), $seeds));
        $resp = $this->request(
            $this->config->onioncrawlerBaseUrl() . '/add',
            'POST',
            $body,
            'application/x-www-form-urlencoded',
            (float) $this->config->timeoutSeconds(),
        );

        if ($resp === null) {
            return self::outcome('unreachable');
        }
        $http = $resp['status'];
        /** @var mixed $data */
        $data = json_decode($resp['body'], true);
        $data = is_array($data) ? $data : [];
        $error = is_string($data['error'] ?? null) ? $data['error'] : '';

        if ($http === 401 || $http === 403) {
            return self::outcome('forbidden', $http);
        }
        if ($http === 429) {
            return self::outcome('rate_limited', $http);
        }
        if ($http === 503) {
            return self::outcome(str_contains($error, 'queue') ? 'queue_full' : 'busy', $http);
        }
        $counts = ['ok', 'dup', 'blocked', 'not-onion', 'capped', 'skipped'];
        if (($http !== 200 && $http !== 202) || array_diff($counts, array_keys($data)) !== []) {
            return self::outcome('error', $http);
        }

        return [
            'ok'               => true,
            'status'           => 'done',
            'http_status'      => $http,
            'ok_count'         => max(0, self::i($data['ok'])),
            'dup'              => max(0, self::i($data['dup'])),
            'blocked'          => max(0, self::i($data['blocked'])),
            'invalid'          => max(0, self::i($data['not-onion'])),
            'capped'           => max(0, self::i($data['capped'])),
            'skipped'          => max(0, self::i($data['skipped'])),
            'queued_for_crawl' => $http === 202 || ($data['queued_for_crawl'] ?? false) === true,
        ];
    }

    /**
     * One seed, with its outcome as one word: queued, duplicate, blocked,
     * invalid, or the request's own status. Kept for callers of the
     * single-seed form.
     *
     * @return array{ok:bool, status:string, http_status:int, ok_count:int, dup:int, blocked:int, invalid:int}
     */
    public function submitOnionSeed(string $seed): array
    {
        $r = $this->submitOnionSeeds([$seed]);
        $status = match (true) {
            $r['status'] !== 'done' => $r['status'],
            $r['ok_count'] >= 1     => 'queued',
            $r['dup'] >= 1          => 'duplicate',
            $r['blocked'] >= 1      => 'blocked',
            $r['invalid'] >= 1      => 'invalid',
            default                 => 'error',
        };
        return [
            'ok'          => $status === 'queued',
            'status'      => $status,
            'http_status' => $r['http_status'],
            'ok_count'    => $r['ok_count'],
            'dup'         => $r['dup'],
            'blocked'     => $r['blocked'],
            'invalid'     => $r['invalid'],
        ];
    }

    /** @return SeedOutcome */
    private static function outcome(string $status, int $http = 0): array
    {
        return [
            'ok'               => false,
            'status'           => $status,
            'http_status'      => $http,
            'ok_count'         => 0,
            'dup'              => 0,
            'blocked'          => 0,
            'invalid'          => 0,
            'capped'           => 0,
            'skipped'          => 0,
            'queued_for_crawl' => false,
        ];
    }

    // -------------------------------------------------------------------------
    // Onion mirror sets
    // -------------------------------------------------------------------------

    /** The member statuses the crawler reports. */
    public const array MIRROR_STATUSES = ['primary', 'mirror', 'clone', 'unverified'];

    /**
     * A v3 onion address out of what an admin typed (a bare address or a URL),
     * lowercased, or null.
     */
    public static function onionHost(string $input): ?string
    {
        $v = strtolower(trim($input));
        if (str_contains($v, '://')) {
            $h = parse_url($v, PHP_URL_HOST);
            $v = is_string($h) ? $h : '';
        }
        $v = rtrim(explode(':', explode('/', $v)[0])[0], '.');
        return preg_match('/^[a-z2-7]{56}\.onion$/', $v) === 1 ? $v : null;
    }

    /**
     * The mirror set of `$host`: `ok` false when the crawler can't be asked,
     * `set` null when the host is in no set.
     *
     * @return array{ok:bool, set:?MirrorSet}
     */
    public function mirrorSet(string $host): array
    {
        $host = self::onionHost($host);
        if ($host === null) {
            return ['ok' => false, 'set' => null];
        }
        $data = $this->getJson('/api/mirrors?host=' . rawurlencode($host));
        if ($data === null) {
            return ['ok' => false, 'set' => null];
        }
        return ['ok' => true, 'set' => self::mapSet($data['set'] ?? null)];
    }

    /**
     * Sets with clones (`clones`) or contested ones (`contested`), biggest
     * first.
     *
     * @return array{ok:bool, total:int, sets:list<MirrorSet>}
     */
    public function mirrorSets(string $filter, int $limit = 20): array
    {
        $filter = in_array($filter, ['clones', 'contested'], true) ? $filter : 'clones';
        $data = $this->getJson('/api/mirror-sets?filter=' . $filter . '&limit=' . max(1, min(100, $limit)));
        if ($data === null) {
            return ['ok' => false, 'total' => 0, 'sets' => []];
        }
        $sets = [];
        foreach (is_array($data['sets'] ?? null) ? $data['sets'] : [] as $row) {
            $set = self::mapSet($row);
            if ($set !== null) {
                $sets[] = $set;
            }
        }
        return ['ok' => true, 'total' => max(0, self::i($data['total'] ?? null)), 'sets' => $sets];
    }

    /**
     * Take down every address of `$host`'s set: the crawler deletes their pages
     * and blocks them for good. `status`: done, no_token, invalid, forbidden,
     * unreachable, busy, error; with done, the hosts and pages removed.
     *
     * @return array{status:string, hosts:list<string>, pages:int}
     */
    public function purgeMirrorSet(string $host): array
    {
        return $this->purge('/purge-set', $host);
    }

    /**
     * Take down one address only (a clone, say): its pages deleted, the
     * address blocked, the rest of its set untouched. Same answer as
     * {@see purgeMirrorSet()}.
     *
     * @return array{status:string, hosts:list<string>, pages:int}
     */
    public function purgeHost(string $host): array
    {
        return $this->purge('/purge', $host);
    }

    /** @return array{status:string, hosts:list<string>, pages:int} */
    private function purge(string $path, string $host): array
    {
        $resp = $this->adminPost($path, $host, []);
        if (is_string($resp)) {
            return ['status' => $resp, 'hosts' => [], 'pages' => 0];
        }
        $hosts = [];
        $pages = 0;
        foreach (is_array($resp['purged'] ?? null) ? $resp['purged'] : [] as $row) {
            if (!is_array($row)) {
                continue;
            }
            $h = self::onionHost(is_string($row['host'] ?? null) ? $row['host'] : '');
            if ($h !== null) {
                $hosts[] = $h;
                $pages += max(0, self::i($row['pages_removed'] ?? null));
            }
        }
        return ['status' => 'done', 'hosts' => $hosts, 'pages' => $pages];
    }

    /**
     * Pin `$host` as the real root of its set, or unpin it. Same statuses as
     * {@see purgeMirrorSet()}.
     */
    public function pinMirrorRoot(string $host, bool $on): string
    {
        $resp = $this->adminPost('/mirrors/pin', $host, ['pin' => $on ? '1' : '0']);
        return is_string($resp) ? $resp : 'done';
    }

    /**
     * POST a host to one of the crawler's admin endpoints. The decoded answer,
     * or the failure as a status word.
     *
     * @param array<string,string> $extra
     * @return array<mixed>|string
     */
    private function adminPost(string $path, string $host, array $extra): array|string
    {
        $token = $this->config->onioncrawlerAdminToken();
        if ($token === '') {
            return 'no_token';
        }
        $host = self::onionHost($host);
        if ($host === null) {
            return 'invalid';
        }
        $resp = $this->request(
            $this->config->onioncrawlerBaseUrl() . $path,
            'POST',
            http_build_query(['host' => $host] + $extra, '', '&', PHP_QUERY_RFC3986),
            'application/x-www-form-urlencoded',
            (float) $this->config->timeoutSeconds(),
            $token,
        );
        if ($resp === null) {
            return 'unreachable';
        }
        return match (true) {
            $resp['status'] === 401, $resp['status'] === 403 => 'forbidden',
            $resp['status'] === 503 => 'busy',
            $resp['status'] !== 200 => 'error',
            default => (static function (string $body): array|string {
                /** @var mixed $d */
                $d = json_decode($body, true);
                return is_array($d) ? $d : 'error';
            })($resp['body']),
        };
    }

    // ── The indexes, for the admin: what is in them, and taking things out ──

    /** `page` and `limit` of a listing, within what the engines accept. */
    private static function paging(int $page, int $limit): string
    {
        return '&page=' . max(1, min(10000, $page)) . '&limit=' . max(1, min(200, $limit));
    }

    /** Engine text: no markup, no control characters, one line, capped. */
    public static function clean(mixed $v, int $max = 300): string
    {
        if (!is_string($v) || $v === '') {
            return '';
        }
        $s = strip_tags(html_entity_decode($v, ENT_QUOTES | ENT_HTML5, 'UTF-8'));
        $s = preg_replace('/[\x00-\x1f\x7f\s]+/u', ' ', $s) ?? '';
        return mb_substr(trim($s), 0, $max);
    }

    /** An onion page address (http/https on a v3 onion), or null. */
    public static function onionUrl(string $input): ?string
    {
        $u = trim($input);
        $scheme = strtolower((string) parse_url($u, PHP_URL_SCHEME));
        if (!in_array($scheme, ['http', 'https'], true) || strlen($u) > 2000 || preg_match('/[\x00-\x20\x7f]/', $u) === 1) {
            return null;
        }
        return self::onionHost((string) parse_url($u, PHP_URL_HOST)) !== null ? $u : null;
    }

    /**
     * The onion hosts the crawler knows: `state` '' (all), active, blocked,
     * trapped or dead; `sort` pages, recent or host.
     *
     * @return array{ok:bool, total:int, hosts:list<array{host:string, title:string, state:string, reason:string, pages:int, errors:int, up:bool, last_ok:int}>}
     */
    public function onionHosts(string $q, string $state, string $sort, int $page, int $limit = 50): array
    {
        $state = in_array($state, ['active', 'blocked', 'trapped', 'dead'], true) ? $state : '';
        $sort  = in_array($sort, ['pages', 'recent', 'host'], true) ? $sort : 'pages';
        $data  = $this->getJson('/api/hosts?q=' . rawurlencode(mb_substr(trim($q), 0, 100)) . '&state=' . $state . '&sort=' . $sort . self::paging($page, $limit));
        if ($data === null) {
            return ['ok' => false, 'total' => 0, 'hosts' => []];
        }
        $hosts = [];
        foreach (is_array($data['hosts'] ?? null) ? $data['hosts'] : [] as $row) {
            if (!is_array($row)) {
                continue;
            }
            // The name as the engine sent it: anything but a host name is dropped, not cleaned.
            $host = is_string($row['host'] ?? null) ? strtolower(trim($row['host'])) : '';
            if (strlen($host) > 255 || preg_match('/^[a-z0-9.-]+\.(onion|i2p)$/', $host) !== 1) {
                continue;
            }
            $hosts[] = [
                'host'    => $host,
                'title'   => self::clean($row['title'] ?? null),
                'state'   => self::clean($row['state'] ?? null, 20),
                'reason'  => self::clean($row['reason'] ?? null, 100),
                'pages'   => max(0, self::i($row['pages'] ?? null)),
                'errors'  => max(0, self::i($row['errors'] ?? null)),
                'up'      => ($row['up'] ?? false) === true,
                'last_ok' => max(0, self::i($row['last_ok'] ?? null)),
            ];
        }
        return ['ok' => true, 'total' => max(0, self::i($data['total'] ?? null)), 'hosts' => $hosts];
    }

    /**
     * The stored onion pages, of one host or all.
     *
     * @return array{ok:bool, total:int, pages:list<array{url:string, host:string, title:string, fetched_at:int, status:int}>}
     */
    public function onionPages(string $host, string $q, int $page, int $limit = 50): array
    {
        $data = $this->getJson('/api/pages?host=' . rawurlencode(self::onionHost($host) ?? '') . '&q=' . rawurlencode(mb_substr(trim($q), 0, 100)) . self::paging($page, $limit));
        if ($data === null) {
            return ['ok' => false, 'total' => 0, 'pages' => []];
        }
        $pages = [];
        foreach (is_array($data['pages'] ?? null) ? $data['pages'] : [] as $row) {
            if (!is_array($row)) {
                continue;
            }
            $url = self::clean($row['url'] ?? null, 2000);
            if ($url === '') {
                continue;
            }
            $pages[] = ['url' => $url, 'host' => self::onionHost(is_string($row['host'] ?? null) ? $row['host'] : '') ?? '',
                        'title' => self::clean($row['title'] ?? null),
                        'fetched_at' => max(0, self::i($row['fetched_at'] ?? null)), 'status' => self::i($row['status'] ?? null)];
        }
        return ['ok' => true, 'total' => max(0, self::i($data['total'] ?? null)), 'pages' => $pages];
    }

    /**
     * The crawl's seed file (`file` false: the engine has none) and the seeds
     * it queued, with how each went.
     *
     * @return array{ok:bool, file:bool, seeds:list<string>, queued_total:int, queued:list<array{url:string, status:string, error:string, enqueued_at:int}>}
     */
    public function onionSeeds(int $page, int $limit = 50): array
    {
        $data = $this->getJson('/api/seeds?x=' . self::paging($page, $limit));
        if ($data === null) {
            return ['ok' => false, 'file' => false, 'seeds' => [], 'queued_total' => 0, 'queued' => []];
        }
        $seeds = [];
        foreach (is_array($data['seeds'] ?? null) ? $data['seeds'] : [] as $u) {
            $u = self::clean($u, 2000);
            if ($u !== '') {
                $seeds[] = $u;
            }
        }
        $queued = [];
        foreach (is_array($data['queued'] ?? null) ? $data['queued'] : [] as $row) {
            if (!is_array($row)) {
                continue;
            }
            $url = self::clean($row['url'] ?? null, 2000);
            if ($url !== '') {
                $queued[] = ['url' => $url, 'status' => self::clean($row['status'] ?? null, 20),
                             'error' => self::clean($row['error'] ?? null, 200), 'enqueued_at' => max(0, self::i($row['enqueued_at'] ?? null))];
            }
        }
        return ['ok' => true, 'file' => ($data['file'] ?? false) === true, 'seeds' => $seeds,
                'queued_total' => max(0, self::i($data['queued_total'] ?? null)), 'queued' => $queued];
    }

    /**
     * Add a line to the crawl's seed file (it is queued at once too) or take
     * it out. `done`, `unchanged`, `invalid`, `too_big`, `no_file`,
     * `forbidden`, `unreachable` or `error`.
     */
    public function onionSeedFile(string $url, bool $add): string
    {
        $resp = $this->request(
            $this->config->onioncrawlerBaseUrl() . ($add ? '/seeds/add' : '/seeds/remove'),
            'POST',
            'url=' . rawurlencode(mb_substr(trim($url), 0, 2000)),
            'application/x-www-form-urlencoded',
            (float) $this->config->timeoutSeconds(),
            $this->config->onioncrawlerAdminToken(),
        );
        if ($resp === null) {
            return 'unreachable';
        }
        /** @var mixed $d */
        $d = json_decode($resp['body'], true);
        return match ($resp['status']) {
            200     => is_array($d) && ($d['changed'] ?? false) === true ? 'done' : 'unchanged',
            400     => 'invalid',
            401, 403 => 'forbidden',
            404     => 'no_file',
            413     => 'too_big',
            default => 'error',
        };
    }

    /**
     * What the admin took out of the onion index.
     *
     * @return array{ok:bool, hosts:list<string>, urls:list<string>}
     */
    public function onionRemoved(): array
    {
        $data = $this->getJson('/api/removed');
        if ($data === null) {
            return ['ok' => false, 'hosts' => [], 'urls' => []];
        }
        $list = static function (mixed $v): array {
            $out = [];
            foreach (is_array($v) ? $v : [] as $x) {
                $x = self::clean($x, 2000);
                if ($x !== '') {
                    $out[] = $x;
                }
            }
            return $out;
        };
        $hosts = [];
        foreach (is_array($data['hosts'] ?? null) ? $data['hosts'] : [] as $h) {
            $h = is_string($h) ? strtolower(trim($h)) : '';
            if (strlen($h) <= 255 && preg_match('/^[a-z0-9.-]+\.(onion|i2p)$/', $h) === 1) {
                $hosts[] = $h;
            }
        }
        return ['ok' => true, 'hosts' => $hosts, 'urls' => $list($data['urls'] ?? null)];
    }

    /**
     * Take an onion host ('host') or page ('url') out of the index, from every
     * answer at once and never crawled again, even while a crawl runs; with
     * `$remove` false, allow it again. Needs the crawler's admin token.
     * `status`: done, no_token, invalid, forbidden, unreachable, error.
     *
     * @return array{status:string, pages:int}
     */
    public function onionRemove(string $kind, string $value, bool $remove): array
    {
        $token = $this->config->onioncrawlerAdminToken();
        if ($token === '') {
            return ['status' => 'no_token', 'pages' => 0];
        }
        // An address that left the list may be allowed back as listed.
        $v = $kind === 'host'
            ? (self::onionHost($value) ?? ($remove ? null : (preg_match('/^[a-z0-9.-]{1,255}$/', $value) === 1 ? $value : null)))
            : ($remove ? self::onionUrl($value) : (strlen($value) <= 2000 && preg_match('/^https?:\/\/\S+$/', $value) === 1 ? $value : null));
        if ($v === null) {
            return ['status' => 'invalid', 'pages' => 0];
        }
        $resp = $this->request(
            $this->config->onioncrawlerBaseUrl() . ($remove ? '/remove' : '/allow'),
            'POST',
            ($kind === 'host' ? 'host=' : 'url=') . rawurlencode($v),
            'application/x-www-form-urlencoded',
            (float) $this->config->timeoutSeconds(),
            $token,
        );
        if ($resp === null) {
            return ['status' => 'unreachable', 'pages' => 0];
        }
        /** @var mixed $d */
        $d = json_decode($resp['body'], true);
        return match (true) {
            $resp['status'] === 401, $resp['status'] === 403 => ['status' => 'forbidden', 'pages' => 0],
            $resp['status'] === 400 => ['status' => 'invalid', 'pages' => 0],
            $resp['status'] !== 200 || !is_array($d) => ['status' => 'error', 'pages' => 0],
            default => ['status' => 'done', 'pages' => max(0, self::i($d['pages_removed'] ?? null))],
        };
    }

    /** A web host name (or bracketed address), lowercased, or ''. */
    public static function webHost(string $input): string
    {
        $h = strtolower(trim($input));
        return strlen($h) <= 253 && preg_match('/^[a-z0-9]([a-z0-9-]{0,62}\.)*[a-z0-9-]{1,63}$|^\[[0-9a-f:.]+\]$/', $h) === 1 ? $h : '';
    }

    /** A link target for an engine-given address: http(s) only, else '#'. */
    public static function safeHref(string $url): string
    {
        $scheme = parse_url($url, PHP_URL_SCHEME);
        return in_array(is_string($scheme) ? strtolower($scheme) : '', ['http', 'https'], true) ? $url : '#';
    }

    /**
     * A GET or a POST to the web search engine (it reads parameters from the
     * query string only): the decoded object, or null.
     *
     * @return array<mixed>|null
     */
    private function webJson(string $method, string $pathAndQuery): ?array
    {
        // The index views wait longer than the health checks: an engine that
        // is taking in a newer index answers after it, and an admin page can
        // afford a few seconds where the dashboard can't.
        $resp = $this->request($this->config->websearchBaseUrl() . $pathAndQuery, $method, $method === 'POST' ? '' : null,
            $method === 'POST' ? 'application/x-www-form-urlencoded' : null,
            max(self::INDEX_TIMEOUT, (float) $this->config->timeoutSeconds()));
        if ($resp === null || $resp['status'] !== 200) {
            return null;
        }
        /** @var mixed $data */
        $data = json_decode($resp['body'], true);
        return is_array($data) ? $data : null;
    }

    /**
     * The sites in the web index: each with its title, its pages and when the
     * last of them was fetched. `sort`: 'pages' (the most first) or 'host'.
     *
     * @return array{ok:bool, total:int, hosts:list<array{host:string, title:string, pages:int, last_fetched:int}>}
     */
    public function webHosts(string $q, string $sort, int $page, int $limit = 50): array
    {
        $data = $this->webJson('GET', '/api/hosts?q=' . rawurlencode(mb_substr(trim($q), 0, 200))
            . '&sort=' . ($sort === 'host' ? 'host' : 'pages') . self::paging($page, $limit));
        if ($data === null) {
            return ['ok' => false, 'total' => 0, 'hosts' => []];
        }
        $hosts = [];
        foreach (is_array($data['hosts'] ?? null) ? $data['hosts'] : [] as $row) {
            if (!is_array($row)) {
                continue;
            }
            $host = self::webHost(is_string($row['host'] ?? null) ? $row['host'] : '');
            if ($host === '') {
                continue;
            }
            $hosts[] = ['host' => $host, 'title' => self::clean($row['title'] ?? null), 'pages' => max(0, self::i($row['pages'] ?? null)),
                        'last_fetched' => max(0, self::i($row['last_fetched'] ?? null))];
        }
        return ['ok' => true, 'total' => max(0, self::i($data['total'] ?? null)), 'hosts' => $hosts];
    }

    /**
     * The pages in the web index, of one site or of all, whose address or
     * title contains `q`, by address.
     *
     * @return array{ok:bool, total:int, pages:list<array{url:string, host:string, title:string, fetched_at:int, status:int}>}
     */
    public function webPages(string $host, string $q, int $page, int $limit = 50): array
    {
        $data = $this->webJson('GET', '/api/pages?host=' . rawurlencode(self::webHost($host)) . '&q=' . rawurlencode(mb_substr(trim($q), 0, 200))
            . self::paging($page, $limit));
        if ($data === null) {
            return ['ok' => false, 'total' => 0, 'pages' => []];
        }
        $pages = [];
        foreach (is_array($data['pages'] ?? null) ? $data['pages'] : [] as $row) {
            if (!is_array($row)) {
                continue;
            }
            $url = self::clean($row['url'] ?? null, 2000);
            if ($url === '') {
                continue;
            }
            $h = parse_url($url, PHP_URL_HOST);
            $pages[] = ['url' => $url, 'host' => self::webHost(is_string($h) ? $h : ''), 'title' => self::clean($row['title'] ?? null),
                        'fetched_at' => max(0, self::i($row['fetched_at'] ?? null)), 'status' => self::i($row['status'] ?? null)];
        }
        return ['ok' => true, 'total' => max(0, self::i($data['total'] ?? null)), 'pages' => $pages];
    }

    /**
     * Take a site ('host': it and its subdomains, also out of the seed file)
     * or one page ('url') out of the web index: out of every answer at once,
     * never crawled again. With `$remove` false, allow it again.
     * `status`: done, invalid, unreachable.
     *
     * @return array{status:string, seeds:int}
     */
    public function webRemove(string $kind, string $value, bool $remove): array
    {
        $value = $kind === 'host' ? self::webHost($value) : (strlen(trim($value)) <= 2000 ? trim($value) : '');
        if ($value === '' || ($kind !== 'host' && $remove && self::safeHref($value) === '#')) {
            return ['status' => 'invalid', 'seeds' => 0];
        }
        $resp = $this->request($this->config->websearchBaseUrl() . ($remove ? '/api/exclude?' : '/api/allow?')
            . ($kind === 'host' ? 'host=' : 'url=') . rawurlencode($value), 'POST', '', 'application/x-www-form-urlencoded',
            (float) $this->config->timeoutSeconds());
        /** @var mixed $d */
        $d = $resp !== null ? json_decode($resp['body'], true) : null;
        return match (true) {
            $resp === null => ['status' => 'unreachable', 'seeds' => 0],
            $resp['status'] === 400 => ['status' => 'invalid', 'seeds' => 0],
            $resp['status'] !== 200 || !is_array($d) => ['status' => 'error', 'seeds' => 0],
            default => ['status' => 'done', 'seeds' => max(0, self::i($d['seeds_removed'] ?? null))],
        };
    }

    /**
     * What was taken out of the web index.
     *
     * @return array{ok:bool, hosts:list<string>, urls:list<string>}
     */
    public function webRemoved(): array
    {
        $data = $this->webJson('GET', '/api/excluded');
        if ($data === null) {
            return ['ok' => false, 'hosts' => [], 'urls' => []];
        }
        $hosts = [];
        foreach (is_array($data['hosts'] ?? null) ? $data['hosts'] : [] as $h) {
            $h = self::webHost(is_string($h) ? $h : '');
            if ($h !== '') {
                $hosts[] = $h;
            }
        }
        $urls = [];
        foreach (is_array($data['urls'] ?? null) ? $data['urls'] : [] as $u) {
            $u = self::clean($u, 2000);
            if ($u !== '') {
                $urls[] = $u;
            }
        }
        return ['ok' => true, 'hosts' => $hosts, 'urls' => $urls];
    }

    /** A 40-hex infohash, lowercased, or null. */
    public static function infohash(string $input): ?string
    {
        $v = strtolower(trim($input));
        return preg_match('/^[0-9a-f]{40}$/', $v) === 1 ? $v : null;
    }

    /**
     * The torrents in the index, the newest first, spam included, or those
     * matching `q`.
     *
     * @return array{ok:bool, total:int, torrents:list<array{infohash:string, name:string, size:int, files:int, category:string}>}
     */
    public function torrents(string $q, int $page, int $limit = 50): array
    {
        $limit = max(1, min(100, $limit));
        $offset = (max(1, min(10000, $page)) - 1) * $limit;
        $resp = $this->request(
            $this->config->torrentdsBaseUrl() . '/api/search?q=' . rawurlencode(mb_substr(trim($q), 0, 200))
                . '&order=latest&show_spam=1&limit=' . $limit . '&offset=' . $offset,
            'GET',
            null,
            null,
            (float) $this->config->timeoutSeconds(),
        );
        /** @var mixed $data */
        $data = $resp !== null && $resp['status'] === 200 ? json_decode($resp['body'], true) : null;
        if (!is_array($data)) {
            return ['ok' => false, 'total' => 0, 'torrents' => []];
        }
        $rows = [];
        foreach (is_array($data['results'] ?? null) ? $data['results'] : [] as $r) {
            if (!is_array($r)) {
                continue;
            }
            $ih = self::infohash(is_string($r['infohash'] ?? null) ? $r['infohash'] : '');
            if ($ih === null) {
                continue;
            }
            $rows[] = ['infohash' => $ih, 'name' => self::clean($r['name'] ?? null), 'size' => max(0, self::i($r['total_size'] ?? null)),
                       'files' => max(0, self::i($r['file_count'] ?? null)), 'category' => self::clean($r['category'] ?? null, 30)];
        }
        return ['ok' => true, 'total' => max(0, self::i($data['total'] ?? null)), 'torrents' => $rows];
    }

    /**
     * Take a torrent out of the index for good: gone from every answer at once,
     * deleted from the store at the indexer's next save, and never taken in
     * again. `done`, `invalid`, `unreachable` or `error`.
     */
    public function removeTorrent(string $infohash): string
    {
        $ih = self::infohash($infohash);
        if ($ih === null) {
            return 'invalid';
        }
        $resp = $this->request(
            $this->config->torrentdsBaseUrl() . '/api/remove?infohash=' . $ih,
            'POST',
            '',
            'application/x-www-form-urlencoded',
            (float) $this->config->timeoutSeconds(),
        );
        return match (true) {
            $resp === null           => 'unreachable',
            $resp['status'] === 200  => 'done',
            $resp['status'] === 400  => 'invalid',
            default                  => 'error',
        };
    }

    /**
     * The torrents taken out.
     *
     * @return array{ok:bool, infohashes:list<string>}
     */
    public function removedTorrents(): array
    {
        $resp = $this->request($this->config->torrentdsBaseUrl() . '/api/removed', 'GET', null, null, (float) $this->config->timeoutSeconds());
        /** @var mixed $data */
        $data = $resp !== null && $resp['status'] === 200 ? json_decode($resp['body'], true) : null;
        if (!is_array($data)) {
            return ['ok' => false, 'infohashes' => []];
        }
        $out = [];
        foreach (is_array($data['infohashes'] ?? null) ? $data['infohashes'] : [] as $h) {
            $ih = self::infohash(is_string($h) ? $h : '');
            if ($ih !== null) {
                $out[] = $ih;
            }
        }
        return ['ok' => true, 'infohashes' => $out];
    }

    /** @return array<mixed>|null */
    private function getJson(string $pathAndQuery): ?array
    {
        $resp = $this->request(
            $this->config->onioncrawlerBaseUrl() . $pathAndQuery,
            'GET',
            null,
            null,
            (float) $this->config->timeoutSeconds(),
        );
        if ($resp === null || $resp['status'] !== 200) {
            return null;
        }
        /** @var mixed $data */
        $data = json_decode($resp['body'], true);
        return is_array($data) ? $data : null;
    }

    /** @return MirrorSet|null */
    private static function mapSet(mixed $row): ?array
    {
        if (!is_array($row)) {
            return null;
        }
        $members = [];
        foreach (is_array($row['members'] ?? null) ? $row['members'] : [] as $m) {
            if (!is_array($m)) {
                continue;
            }
            $host = self::onionHost(is_string($m['host'] ?? null) ? $m['host'] : '');
            $status = is_string($m['status'] ?? null) ? $m['status'] : '';
            if ($host === null || !in_array($status, self::MIRROR_STATUSES, true)) {
                continue;
            }
            $lastOk = $m['last_ok'] ?? null;
            $members[] = [
                'host'           => $host,
                'status'         => $status,
                'up'             => ($m['up'] ?? false) === true,
                'last_ok'        => is_int($lastOk) || is_float($lastOk) ? (int) $lastOk : null,
                'listed_by'      => max(0, self::i($m['listed_by'] ?? null)),
                'publishes_list' => ($m['publishes_list'] ?? false) === true,
                'pinned'         => ($m['pinned'] ?? false) === true,
            ];
        }
        if ($members === []) {
            return null;
        }
        $primary = self::onionHost(is_string($row['primary'] ?? null) ? $row['primary'] : '');
        return [
            'primary'   => $primary ?? $members[0]['host'],
            'declared'  => ($row['declared'] ?? false) === true,
            'pinned'    => ($row['pinned'] ?? false) === true,
            'contested' => ($row['contested'] ?? false) === true,
            'clones'    => max(0, self::i($row['clones'] ?? null)),
            'members'   => $members,
        ];
    }

    // -------------------------------------------------------------------------
    // Metrics parsing (Prometheus text OR JSON) — public static for isolation
    // -------------------------------------------------------------------------

    /**
     * Parse a metrics body as JSON *or* Prometheus text, auto-detecting which.
     * JSON is preferred when the content-type says so or the body opens with
     * `{`/`[`; otherwise Prometheus text is tried first. Either way both
     * strategies are attempted before giving up, so a mislabelled endpoint still
     * parses.
     *
     * @return array<string,float>
     */
    public static function parseMetrics(string $body, string $contentType = ''): array
    {
        $text = trim($body);
        if ($text === '') {
            return [];
        }
        $looksJson = str_contains(strtolower($contentType), 'json')
            || $text[0] === '{' || $text[0] === '[';

        if ($looksJson) {
            $json = self::tryFlattenJson($text);
            if ($json !== null) {
                return $json;
            }
        }

        $prom = self::parsePrometheus($text);
        if ($prom !== []) {
            return $prom;
        }

        // Last resort: it may have been unadvertised JSON.
        return self::tryFlattenJson($text) ?? [];
    }

    /** @return array<string,float>|null */
    private static function tryFlattenJson(string $text): ?array
    {
        /** @var mixed $data */
        $data = json_decode($text, true);
        if (!is_array($data)) {
            return null;
        }
        return self::flattenJson($data);
    }

    /**
     * Parse Prometheus text-exposition `name value` lines. `#` HELP/TYPE
     * comments and blanks are ignored; a trailing timestamp is tolerated. A
     * labelled series (`name{a="b"} 3`) is stored under both the full token and
     * the bare base name (first series wins for the base name).
     *
     * @return array<string,float>
     */
    public static function parsePrometheus(string $text): array
    {
        $out = [];
        foreach (preg_split('/\R/', $text) ?: [] as $raw) {
            $line = trim($raw);
            if ($line === '' || $line[0] === '#') {
                continue;
            }
            $parts = preg_split('/\s+/', $line) ?: [];
            if (count($parts) < 2) {
                continue;
            }
            $name = $parts[0];
            $num  = self::toNumber($parts[1]);
            if ($num === null) {
                continue;
            }
            $base = strstr($name, '{', true);
            $base = $base === false ? $name : $base;
            if (!array_key_exists($base, $out)) {
                $out[$base] = $num;
            }
            if (str_contains($name, '{')) {
                $out[$name] = $num;
            }
        }
        return $out;
    }

    /**
     * Flatten a JSON object one level into numeric `key -> float` pairs.
     * Top-level scalars are kept; a nested object contributes `parent_child`
     * keys for its numeric leaves. Numeric strings are coerced. Lists, null and
     * deeper nesting are ignored — a status card wants a handful of numbers.
     *
     * @param array<array-key,mixed> $obj
     * @return array<string,float>
     */
    public static function flattenJson(array $obj): array
    {
        $out = [];
        foreach ($obj as $k => $v) {
            $key = (string) $k;
            if (is_bool($v)) {
                $out[$key] = $v ? 1.0 : 0.0;
            } elseif (is_int($v) || is_float($v)) {
                if (is_finite((float) $v)) {
                    $out[$key] = (float) $v;
                }
            } elseif (is_string($v)) {
                $num = self::toNumber($v);
                if ($num !== null) {
                    $out[$key] = $num;
                }
            } elseif (is_array($v)) {
                foreach ($v as $k2 => $v2) {
                    $sub = $key . '_' . (string) $k2;
                    if (is_bool($v2)) {
                        $out[$sub] = $v2 ? 1.0 : 0.0;
                    } elseif ((is_int($v2) || is_float($v2)) && is_finite((float) $v2)) {
                        $out[$sub] = (float) $v2;
                    } elseif (is_string($v2)) {
                        $num = self::toNumber($v2);
                        if ($num !== null) {
                            $out[$sub] = $num;
                        }
                    }
                }
            }
        }
        return $out;
    }

    /** Parse a Prometheus/JSON scalar to a finite float, else null (drops NaN/Inf). */
    private static function toNumber(string $text): ?float
    {
        $s = trim($text);
        if ($s === '' || !is_numeric($s)) {
            return null;
        }
        $v = (float) $s;
        return is_finite($v) ? $v : null;
    }

    /** Render a metric for display: an integer when integral, else a short float. */
    private static function formatNumber(float $v): string
    {
        if (floor($v) === $v && abs($v) < 1.0e15) {
            return (string) (int) $v;
        }
        return rtrim(rtrim(sprintf('%.6f', $v), '0'), '.');
    }

    // -------------------------------------------------------------------------
    // Transport
    // -------------------------------------------------------------------------

    /**
     * One HTTP request via the stream wrapper. Returns [status, content_type,
     * body] or null on any transport failure. `@fopen` keeps a connection-
     * refused warning out of AstrX's error mask (else a 500). Never follows a
     * redirect; caps the body at MAX_BODY.
     *
     * @return array{status:int, content_type:string, body:string}|null
     */
    private function request(string $url, string $method, ?string $body, ?string $contentType, float $timeout, string $bearer = ''): ?array
    {
        $header = "Accept: application/json, text/plain, */*\r\nConnection: close\r\n";
        if ($bearer !== '' && preg_match('/^[\x21-\x7e]+$/', $bearer) === 1) {
            $header .= 'Authorization: Bearer ' . $bearer . "\r\n";
        }
        $http   = [
            'method'          => $method,
            'timeout'         => max(0.1, $timeout),
            'ignore_errors'   => true,   // read the body even on a 4xx/5xx status
            'follow_location' => 0,      // never chase a redirect (SSRF hardening)
            'max_redirects'   => 0,
        ];
        if ($body !== null) {
            $header       .= 'Content-Type: ' . ($contentType ?? 'application/x-www-form-urlencoded') . "\r\n";
            $http['content'] = $body;
        }
        $http['header'] = $header;

        $ctx = stream_context_create(['http' => $http]);
        // Total wall-clock budget for the whole exchange (connect + headers +
        // body), so the body read below cannot outlast it.
        $deadline = microtime(true) + max(0.1, $timeout);
        $fp  = @fopen($url, 'rb', false, $ctx);
        if ($fp === false) {
            return null;
        }
        $meta = stream_get_meta_data($fp);
        // The stream `timeout` only bounds a SINGLE read: a backend dribbling one
        // byte per <timeout window keeps every read alive, so stream_get_contents
        // would pin this request far past `timeout`. Read the body under a TOTAL
        // wall-clock deadline instead, so a slow-drip straggler is reaped near the
        // timeout. (fopen()'s status+header read is still bounded per-read by the
        // context timeout and, as a synchronous admin page, by max_execution_time.)
        $raw  = self::readCapped($fp, self::MAX_BODY, $deadline);
        fclose($fp);

        $status = 0;
        $ctype  = '';
        $wrapper = $meta['wrapper_data'] ?? null;
        if (is_array($wrapper)) {
            foreach ($wrapper as $line) {
                if (!is_string($line)) {
                    continue;
                }
                if ($status === 0 && preg_match('#^HTTP/\d(?:\.\d)?\s+(\d{3})#', $line, $m) === 1) {
                    $status = (int) $m[1];
                } elseif (stripos($line, 'Content-Type:') === 0) {
                    $ctype = trim(substr($line, 13));
                }
            }
        }

        return [
            'status'       => $status,
            'content_type' => $ctype,
            'body'         => $raw,
        ];
    }

    /**
     * Read up to $max bytes from $fp under a TOTAL wall-clock $deadline (a
     * microtime(true) timestamp), so a slow-drip backend cannot pin the request
     * past its timeout. Non-blocking reads gated by stream_select against the
     * shrinking remaining budget; returns whatever was read when the deadline (or
     * EOF) is hit — a partial/empty body degrades to a friendly DOWN row upstream.
     *
     * @param resource $fp
     */
    private static function readCapped($fp, int $max, float $deadline): string
    {
        stream_set_blocking($fp, false);
        $buf = '';
        while (strlen($buf) <= $max) {
            $remaining = $deadline - microtime(true);
            if ($remaining <= 0) {
                break;
            }
            $read   = [$fp];
            $write  = null;
            $except = null;
            $sec    = (int) $remaining;
            $usec   = (int) (($remaining - $sec) * 1000000);
            $ready  = @stream_select($read, $write, $except, $sec, $usec);
            if ($ready === false || $ready === 0) {
                break; // select error, or no data arrived within the budget
            }
            // The loop guard (strlen($buf) <= $max) guarantees this is >= 1;
            // max(1, ...) makes that provable to the type checker.
            $chunk = fread($fp, max(1, min(65536, $max + 1 - strlen($buf))));
            if ($chunk === '' || $chunk === false) {
                if (feof($fp)) {
                    break; // EOF — whole body read
                }
                continue;
            }
            $buf .= $chunk;
        }
        return substr($buf, 0, $max);
    }

    /** Cast mixed→int safely (PHPStan level 10). */
    private static function i(mixed $v, int $default = 0): int
    {
        return is_int($v) ? $v : (is_numeric($v) ? (int) $v : $default);
    }
}
