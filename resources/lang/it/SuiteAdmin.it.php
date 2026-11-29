<?php
declare(strict_types=1);

/**
 * Pannello di stato della suite (admin) — locale it.
 *
 * Caricato da AdminSuiteController tramite load('SuiteAdmin').
 * Le chiavi rispecchiano 1:1 la controparte en (check_lang_parity.php).
 */
return [
    'suiteadmin.heading'            => 'Stato della suite',
    'suiteadmin.intro'             => 'Salute e metriche principali in tempo reale dei quattro motori standalone di astrx-suite. Un backend non attivo è mostrato come DOWN e non compromette mai questa pagina.',
    'suiteadmin.up'                => 'ATTIVO',
    'suiteadmin.down'              => 'DOWN',
    'suiteadmin.col.engine'        => 'Motore',
    'suiteadmin.col.status'        => 'Stato',
    'suiteadmin.col.latency'       => 'Latenza',
    'suiteadmin.col.health'        => 'Salute',
    'suiteadmin.col.metrics'       => 'Metriche',
    'suiteadmin.col.control'       => 'Controllo',
    'suiteadmin.control.onion_seed' => 'Accetta seed onion (sotto)',
    'suiteadmin.control.none'      => 'Solo visualizzazione',
    'suiteadmin.seed.heading'      => 'Invia seed onion',
    'suiteadmin.seed.intro'        => 'Metti in coda URL .onion per il crawler onion. Passano dal suo endpoint /add, l\'unica azione di scrittura che un motore della suite espone, e vengono controllati con le sue blocklist e i suoi limiti. Se un crawl è in corso, aspettano nella sua coda e vengono visitati in quel crawl.',
    'suiteadmin.seed.label'        => 'URL onion',
    'suiteadmin.seed.hint'         => 'Uno per riga, al massimo 100 alla volta. Le righe che iniziano con # sono ignorate.',
    'suiteadmin.seed.submit'       => 'Invia seed',
    'suiteadmin.seed.n_queued'     => 'In coda per il crawl: {count}.',
    'suiteadmin.seed.n_duplicate'  => 'Già noti al crawler: {count}.',
    'suiteadmin.seed.n_blocked'    => 'Nella blocklist anti-abuso, rifiutati: {count}.',
    'suiteadmin.seed.n_invalid'    => 'Non sono indirizzi .onion validi: {count}.',
    'suiteadmin.seed.n_capped'     => 'Oltre i limiti del crawler per i seed inviati: {count}.',
    'suiteadmin.seed.n_skipped'    => 'Oltre il limite per invio, non esaminati: {count}.',
    'suiteadmin.seed.during_crawl' => 'Un crawl è in corso: verranno visitati in questo crawl.',
    'suiteadmin.seed.too_many'     => 'Invia al massimo {max} seed alla volta.',
    'suiteadmin.seed.forbidden'    => 'Il crawler ha rifiutato l\'invio: il suo endpoint /add richiede un token o l\'invio pubblico attivo.',
    'suiteadmin.seed.rate_limited' => 'Troppi invii di seguito. Attendi qualche secondo e riprova.',
    'suiteadmin.seed.busy'         => 'L\'indice del crawler è in scrittura. Riprova tra un momento.',
    'suiteadmin.seed.queue_full'   => 'La coda dei seed in attesa è piena finché il crawl in corso non la smaltisce. Riprova più tardi.',
    'suiteadmin.seed.unreachable'  => 'Il motore onioncrawler non è raggiungibile.',
    'suiteadmin.seed.empty'        => 'Inserisci prima almeno un URL onion.',
    'suiteadmin.seed.error'        => 'Non è stato possibile inviare i seed.',
];
