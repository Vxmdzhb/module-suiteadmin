<?php
declare(strict_types=1);

/**
 * Suite admin / status panel — en locale.
 *
 * Loaded by AdminSuiteController via load('SuiteAdmin').
 * Keys mirror the it counterpart 1:1 (check_lang_parity.php).
 */
return [
    'suiteadmin.heading'            => 'Suite status',
    'suiteadmin.intro'             => 'Live health and key metrics of the four standalone astrx-suite engines. A backend that is down is shown as DOWN and never breaks this page.',
    'suiteadmin.up'                => 'UP',
    'suiteadmin.down'              => 'DOWN',
    'suiteadmin.col.engine'        => 'Engine',
    'suiteadmin.col.status'        => 'Status',
    'suiteadmin.col.latency'       => 'Latency',
    'suiteadmin.col.health'        => 'Health',
    'suiteadmin.col.metrics'       => 'Metrics',
    'suiteadmin.col.control'       => 'Control',
    'suiteadmin.control.onion_seed' => 'Accepts onion seeds (below)',
    'suiteadmin.control.none'      => 'Display only',
    'suiteadmin.seed.heading'      => 'Submit onion seeds',
    'suiteadmin.seed.intro'        => 'Queue .onion URLs for the onion crawler. They go through its /add endpoint, the only write action any suite engine exposes, and are checked against its blocklists and limits. While a crawl is running they wait in its queue and are crawled in that run.',
    'suiteadmin.seed.label'        => 'Onion URLs',
    'suiteadmin.seed.hint'         => 'One per line, at most 100 at a time. Lines starting with # are ignored.',
    'suiteadmin.seed.submit'       => 'Submit seeds',
    'suiteadmin.seed.n_queued'     => 'Queued for crawling: {count}.',
    'suiteadmin.seed.n_duplicate'  => 'Already known to the crawler: {count}.',
    'suiteadmin.seed.n_blocked'    => 'On the abuse blocklist, rejected: {count}.',
    'suiteadmin.seed.n_invalid'    => 'Not valid .onion addresses: {count}.',
    'suiteadmin.seed.n_capped'     => 'Over the crawler\'s limits for submitted seeds: {count}.',
    'suiteadmin.seed.n_skipped'    => 'Past the per-submission limit, not looked at: {count}.',
    'suiteadmin.seed.during_crawl' => 'A crawl is running: they will be crawled in this run.',
    'suiteadmin.seed.too_many'     => 'Submit at most {max} seeds at a time.',
    'suiteadmin.seed.forbidden'    => 'The crawler refused the submission: its /add endpoint needs a token or public submission switched on.',
    'suiteadmin.seed.rate_limited' => 'Too many submissions in a row. Wait a few seconds and submit again.',
    'suiteadmin.seed.busy'         => 'The crawler\'s index is being written. Submit again in a moment.',
    'suiteadmin.seed.queue_full'   => 'The crawler\'s queue of waiting seeds is full until the running crawl takes it in. Submit again later.',
    'suiteadmin.seed.unreachable'  => 'The onioncrawler engine is unreachable.',
    'suiteadmin.seed.empty'        => 'Enter at least one onion URL first.',
    'suiteadmin.seed.error'        => 'The seeds could not be submitted.',
];
