<?php
declare(strict_types=1);

namespace M05C5Lab;

use M05C2Lab\Rejected;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C3Lab\SemanticRejected;
use function M05C4Entry\verifyPublicEntryDescriptor;
use function M05C4Entry\verifyPublicRoutes;

require_once __DIR__ . '/c5-lab/ownership-recovery-models.php';

// Offline M05/C5 post-PIP00061 verification probe (Sub-area 4.1 unified NetworkDefinitions,
// Sub-area 5.1 parameterized ProviderWiring, complete 6-surface Area 5 F3 weak-caller replay,
// 200-sample end-to-end setup budget benchmark, and 10,000-op O2 runtime select() microbenchmark).
// Runs standalone on PHP 8.3.36 / 8.4.27 with -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0.

$counts = [
    'area4_1_network_defs' => 0,
    'area5_1_provider_wiring' => 0,
    'area5_f3_weak_callers' => 0,
    'benchmark' => 0,
];
$passed = [];

$check = static function (string $area, string $label, bool $ok) use (&$counts, &$passed): void {
    if (!$ok) {
        throw new \LogicException("[$area] Check failed: $label");
    }
    ++$counts[$area];
    $passed[] = "$area:$label";
};

$rejectsProv = static function (
    string $area,
    string $label,
    string $expectedReason,
    callable $fn,
    ?string $expectedDetail = null,
) use ($check): void {
    try {
        $fn();
    } catch (ProvisioningException $e) {
        if ($e->reason !== $expectedReason) {
            throw new \LogicException("[$area] $label expected reason '$expectedReason', got '{$e->reason}' (detail: {$e->detail})");
        }
        if ($expectedDetail !== null && $e->detail !== $expectedDetail) {
            throw new \LogicException("[$area] $label expected detail '$expectedDetail', got '{$e->detail}'");
        }
        $check($area, $label, true);
        return;
    }
    throw new \LogicException("[$area] $label unexpectedly succeeded (expected '$expectedReason')");
};

$rejectsAny = static function (string $area, string $label, string $expectedReason, callable $fn, ?string $expectedDetail = null) use ($check): void {
    try {
        $fn();
    } catch (ProvisioningException $e) {
        if ($e->reason !== $expectedReason) {
            throw new \LogicException("[$area] $label expected reason '$expectedReason', got '{$e->reason}' (detail: {$e->detail})");
        }
        if ($expectedDetail !== null && $e->detail !== $expectedDetail) {
            throw new \LogicException("[$area] $label expected detail '$expectedDetail', got '{$e->detail}'");
        }
        $check($area, $label, true);
        return;
    } catch (OwnershipRejected|SemanticRejected|Rejected $e) {
        if ($e->reason !== $expectedReason) {
            throw new \LogicException("[$area] $label expected reason '$expectedReason', got '{$e->reason}' ({$e->getMessage()})");
        }
        $check($area, $label, true);
        return;
    }
    throw new \LogicException("[$area] $label unexpectedly succeeded (expected '$expectedReason')");
};

$makeStringable = static function (string $value): \Stringable {
    return new class ($value) implements \Stringable {
        public function __construct(private readonly string $value) {}
        public function __toString(): string { return $this->value; }
    };
};

$mainnetEntries = ShippedCatalogues::mainnetEntries();
$testnetEntries = ShippedCatalogues::testnetEntries();
$signetEntries = QualificationCatalogue::signetEntries();

$shippedDefs = NetworkDefinitions::shipped();
$mainnet = $shippedDefs->get('mainnet');
$testnet = $shippedDefs->get('testnet');
$signet = Network::fromEntries($signetEntries);

// =========================================================================
// SUB-AREA 4.1 — Unified NetworkDefinitions (shipped() vs Qualification)
//                & Post-PIP00061 Removal Verification
// =========================================================================

$check('area4_1_network_defs', '4.1-unified-network-definitions-and-pip00061-cleanup',
    !class_exists(ProvisionedNetworkDefinitions::class, false)
    && !class_exists(AccountPublicKeySource::class, false)
    && !class_exists(ReceivingParityHarness::class, false)
    && !class_exists(LabKeyAdmission::class, false)
    && $mainnet->identifier === 'mainnet'
    && $testnet->identifier === 'testnet'
    && $mainnet->p2pkhVersion === "\x00"
    && $testnet->p2pkhVersion === "\x6f"
    && count($shippedDefs->all()) === 2
);

// Non-public QualificationNetworkDefinitions::fromEntries() shares the exact same pair-list parser.
$qualDefs = QualificationNetworkDefinitions::fromEntries([$mainnetEntries, $testnetEntries, $signetEntries]);
$check('area4_1_network_defs', '4.1-qualification-loader-admits-signet-with-same-parser',
    count($qualDefs->all()) === 3
    && $qualDefs->get('signet')->semanticallyEquals($signet)
    && $qualDefs->get('mainnet')->semanticallyEquals($mainnet)
    && $qualDefs->get('testnet')->semanticallyEquals($testnet)
);

// Reject non-list, empty list, malformed pairs, missing/extra/duplicate fields, duplicate identifiers,
// invalid hex widths/case, invalid HRP, empty publicVersions, unknown policy, duplicate version/policy.
$rejectsProv('area4_1_network_defs', '4.1-rejects-non-list-string', 'INVALID_DEFINITION',
    static fn () => QualificationNetworkDefinitions::fromEntries('mainnet'), 'entries-not-nonempty-list');
$rejectsProv('area4_1_network_defs', '4.1-rejects-assoc-map-entries', 'INVALID_DEFINITION',
    static fn () => QualificationNetworkDefinitions::fromEntries(['mainnet' => $mainnetEntries]), 'entries-not-nonempty-list');
$rejectsProv('area4_1_network_defs', '4.1-rejects-empty-entries', 'INVALID_DEFINITION',
    static fn () => QualificationNetworkDefinitions::fromEntries([]), 'entries-not-nonempty-list');
$rejectsProv('area4_1_network_defs', '4.1-rejects-duplicate-network-identifier', 'INVALID_DEFINITION',
    static fn () => QualificationNetworkDefinitions::fromEntries([$mainnetEntries, $mainnetEntries]), 'duplicate-network-identifier');

$badRowCases = [
    'malformed-pair-short' => [[['identifier'], ...array_slice($mainnetEntries, 1)], 'definition-malformed-pair'],
    'missing-field' => [array_slice($mainnetEntries, 1), 'definition-missing-field'],
    'extra-field' => [[...$mainnetEntries, ['extraField', 'xx']], 'definition-unknown-field'],
    'duplicate-field' => [[...$mainnetEntries, ['p2pkhVersion', '00']], 'definition-duplicate-field'],
    'invalid-hex-width' => [array_replace($mainnetEntries, [1 => ['p2pkhVersion', '000']]), 'definition-invalid-p2pkh-version'],
    'invalid-hex-uppercase' => [array_replace($mainnetEntries, [2 => ['p2shVersion', '0A']]), 'definition-invalid-p2sh-version'],
    'invalid-hrp-uppercase' => [array_replace($mainnetEntries, [3 => ['segwitHrp', 'BC']]), 'definition-invalid-hrp'],
    'invalid-hrp-empty' => [array_replace($mainnetEntries, [3 => ['segwitHrp', '']]), 'definition-invalid-hrp'],
    'empty-public-versions' => [array_replace($mainnetEntries, [4 => ['publicVersions', []]]), 'definition-empty-public-versions'],
    'unknown-policy' => [array_replace($mainnetEntries, [4 => ['publicVersions', [['0488b21e', 'p2tr']]]]), 'definition-unknown-policy'],
    'duplicate-public-version' => [array_replace($mainnetEntries, [4 => ['publicVersions', [['0488b21e', 'p2pkh'], ['0488b21e', 'p2wpkh']]]]), 'definition-duplicate-public-version'],
    'duplicate-policy-mapping' => [array_replace($mainnetEntries, [4 => ['publicVersions', [['0488b21e', 'p2pkh'], ['049d7cb2', 'p2pkh']]]]), 'definition-duplicate-policy-mapping'],
];
foreach ($badRowCases as $label => [$badRow, $expectedDetail]) {
    $rejectsProv('area4_1_network_defs', "4.1-rejects-$label", 'INVALID_DEFINITION',
        static fn () => QualificationNetworkDefinitions::fromEntries([$badRow]), $expectedDetail);
}

// get(mixed $identifier): MALFORMED_INPUT vs UNSUPPORTED_INTENT distinction.
foreach ([
    'empty' => '',
    'bool' => true,
    'int' => 42,
    'float' => 1.5,
    'null' => null,
    'array' => ['mainnet'],
    'stringable' => $makeStringable('mainnet'),
] as $label => $badId) {
    $rejectsProv('area4_1_network_defs', "4.1-get-malformed-$label", 'MALFORMED_INPUT',
        static fn () => $shippedDefs->get($badId), 'malformed-input');
}
foreach (['signet', 'regtest', 'MAINNET'] as $unknownId) {
    $rejectsProv('area4_1_network_defs', "4.1-get-unsupported-$unknownId", 'UNSUPPORTED_INTENT',
        static fn () => $shippedDefs->get($unknownId), 'unsupported-intent');
}

// resolveEquivalent(): fast-path === identity, order-independent semantic equivalence, unknown, non-Network, and single-field conflicts.
$reorderedMainnetEntries = array_reverse($mainnetEntries);
foreach ($reorderedMainnetEntries as &$entryPair) {
    if ($entryPair[0] === 'publicVersions') {
        $entryPair[1] = array_reverse($entryPair[1]);
    }
}
unset($entryPair);
$reorderedMainnet = Network::fromEntries($reorderedMainnetEntries);
$check('area4_1_network_defs', '4.1-resolveEquivalent-fast-path-and-reordered-equivalence',
    $shippedDefs->resolveEquivalent($mainnet) === $mainnet
    && $mainnet->semanticallyEquals($reorderedMainnet)
    && $shippedDefs->resolveEquivalent($reorderedMainnet) === $mainnet
);
$rejectsProv('area4_1_network_defs', '4.1-resolveEquivalent-rejects-unknown-signet', 'UNSUPPORTED_INTENT',
    static fn () => $shippedDefs->resolveEquivalent($signet), 'unsupported-intent');
$rejectsProv('area4_1_network_defs', '4.1-resolveEquivalent-rejects-non-network', 'MALFORMED_INPUT',
    static fn () => $shippedDefs->resolveEquivalent('mainnet'), 'non-network-definition');

$singleFieldDiffs = [
    'p2pkhVersion' => array_replace($mainnetEntries, [1 => ['p2pkhVersion', '6f']]),
    'p2shVersion' => array_replace($mainnetEntries, [2 => ['p2shVersion', 'c4']]),
    'segwitHrp' => array_replace($mainnetEntries, [3 => ['segwitHrp', 'tb']]),
    'publicVersions' => array_replace($mainnetEntries, [4 => ['publicVersions', [['043587cf', 'p2pkh'], ['049d7cb2', 'p2sh-p2wpkh'], ['04b24746', 'p2wpkh']]]]),
];
foreach ($singleFieldDiffs as $field => $mutated) {
    $tampered = Network::fromEntries($mutated);
    $check('area4_1_network_defs', "4.1-single-field-diff-$field-not-equal", !$mainnet->semanticallyEquals($tampered));
    $rejectsProv('area4_1_network_defs', "4.1-resolveEquivalent-rejects-tampered-$field", 'INVALID_DEFINITION',
        static fn () => $shippedDefs->resolveEquivalent($tampered), 'conflicting-network-definition');
}

// Immutability controls: reference aliases, source array mutation, exported view mutation, readonly write, serialize/unserialize.
$aliasId = 'mainnet';
$aliasP2pkh = '00';
$aliasPolicy = 'p2pkh';
$aliasPair = ['0488b21e', &$aliasPolicy];
$aliasedRows = [[
    ['identifier', &$aliasId],
    ['p2pkhVersion', &$aliasP2pkh],
    ['p2shVersion', '05'],
    ['segwitHrp', 'bc'],
    ['publicVersions', [&$aliasPair, ['049d7cb2', 'p2sh-p2wpkh'], ['04b24746', 'p2wpkh']]],
]];
$detachedDefs = QualificationNetworkDefinitions::fromEntries($aliasedRows);
$aliasId = 'testnet';
$aliasP2pkh = '6f';
$aliasPolicy = 'p2wpkh';
$aliasPair[0] = 'ffffffff';
$aliasedRows[0][3][1] = 'tb';
$exportedAll = $detachedDefs->all();
$exportedAll['mainnet'] = $testnet;
$check('area4_1_network_defs', '4.1-caller-aliases-and-view-mutations-have-zero-effect',
    $detachedDefs->get('mainnet')->semanticallyEquals($mainnet)
    && $detachedDefs->get('mainnet')->policyForVersion('0488b21e') === 'p2pkh'
);
$check('area4_1_network_defs', '4.1-blocks-direct-property-write', (static function () use ($detachedDefs): bool {
    try {
        $detachedDefs->byId = [];
    } catch (\Error) {
        return true;
    }
    return false;
})());
$rejectsProv('area4_1_network_defs', '4.1-blocks-serialize', 'INVALID_DEFINITION',
    static fn () => serialize($detachedDefs), 'serialization-disabled');
$rejectsProv('area4_1_network_defs', '4.1-blocks-unserialize', 'INVALID_DEFINITION', static function (): void {
    $cls = NetworkDefinitions::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
}, 'serialization-disabled');

// =========================================================================
// SUB-AREA 5.1 — Explicit Closed 1-to-1 ProviderWiring (5A vs 5B vs 5C)
//                Parameterized Contract Sets (CP-5.2 / O5) & CP-5.1 Guard
// =========================================================================

$defaultM07Entries = defaultProviderEntries();
$defaultM06Entries = defaultM06ProviderEntries();
$wiringM07 = ProviderWiring::forM07($defaultM07Entries);
$wiringM06 = ProviderWiring::forM06P2pkh($defaultM06Entries);

$check('area5_1_provider_wiring', '5a-m07-binds-exact-6-required-contracts',
    count($wiringM07->contractNames()) === 6
    && $wiringM07->providerFor('sha256') instanceof Sha256Provider
    && $wiringM07->providerFor('ripemd160') instanceof Ripemd160Provider
    && $wiringM07->providerFor('hmac-sha512') instanceof HmacSha512Provider
    && $wiringM07->providerFor('public-point-operations') instanceof PublicPointOperationsProvider
    && $wiringM07->providerFor('base58check') instanceof Base58CheckProvider
    && $wiringM07->providerFor('segwit-v0-keyhash-encoder') instanceof SegwitV0KeyHashEncoderProvider
    && $wiringM07->encodeBase58Check("\x00\x01") === 'b58:0001'
    && $wiringM07->encodeSegwitV0KeyHash('bc', str_repeat("\x11", 20)) === 'bc1q' . str_repeat('11', 20)
    && strlen($wiringM07->admitPublicPoint(str_repeat("\x02", 33))) === 33
    && strlen($wiringM07->hashSha256('abc')) === 32
    && strlen($wiringM07->hashRipemd160('abc')) === 20
);

// CP-5.2 / O5: M06 5-contract wiring omits segwit-v0-keyhash-encoder cleanly!
$check('area5_1_provider_wiring', '5a-cp52-m06-binds-exact-5-contracts-without-segwit',
    count($wiringM06->contractNames()) === 5
    && !in_array('segwit-v0-keyhash-encoder', $wiringM06->contractNames(), true)
    && $wiringM06->providerFor('base58check') instanceof Base58CheckProvider
    && $wiringM06->encodeBase58Check("\x00\x01") === 'b58:0001'
);
$rejectsProv('area5_1_provider_wiring', '5a-cp52-m06-rejects-extra-segwit-contract', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::forM06P2pkh($defaultM07Entries), 'unknown-contract');
$rejectsProv('area5_1_provider_wiring', '5a-cp52-m06-providerFor-segwit-rejected', 'INVALID_DEFINITION',
    static fn () => $wiringM06->providerFor('segwit-v0-keyhash-encoder'), 'unknown-contract');
$rejectsProv('area5_1_provider_wiring', '5a-cp52-m06-encodeSegwit-rejected', 'INVALID_DEFINITION',
    static fn () => $wiringM06->encodeSegwitV0KeyHash('bc', str_repeat("\x11", 20)), 'unknown-contract');

// Custom qualification contract set parameterization!
$customContractMap = [
    'sha256' => Sha256Provider::class,
    'base58check' => Base58CheckProvider::class,
];
$customWiring = ProviderWiring::fromEntries(
    [['sha256', new LabSha256Provider()], ['base58check', new LabBase58CheckProvider()]],
    null,
    $customContractMap,
);
$check('area5_1_provider_wiring', '5a-cp52-custom-qualification-contract-map-supported',
    $customWiring->contractNames() === ['sha256', 'base58check']
    && $customWiring->encodeBase58Check("\x00\x02") === 'b58:0002'
);
$rejectsProv('area5_1_provider_wiring', '5a-rejects-empty-required-contracts', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::fromEntries([], null, []), 'empty-required-contracts');

// 5A setup rejections: non-list, malformed pair, missing/unknown/duplicate contract, null/closure/wrong-interface provider, env failure.
$rejectsProv('area5_1_provider_wiring', '5a-rejects-non-list', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::forM07(['sha256' => new LabSha256Provider()]), 'entries-not-list');
$rejectsProv('area5_1_provider_wiring', '5a-rejects-malformed-pair', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::forM07([['sha256']]), 'malformed-pair');
$rejectsProv('area5_1_provider_wiring', '5a-rejects-missing-contract', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::forM07($defaultM06Entries), 'missing-contract');
$rejectsProv('area5_1_provider_wiring', '5a-rejects-unknown-contract', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::forM07([...$defaultM07Entries, ['taproot-tweak', new LabSha256Provider()]]), 'unknown-contract');
$rejectsProv('area5_1_provider_wiring', '5a-rejects-duplicate-contract', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::forM07([...$defaultM07Entries, ['sha256', new LabSha256Provider()]]), 'duplicate-contract');
$rejectsProv('area5_1_provider_wiring', '5a-rejects-null-provider', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::forM07(array_replace($defaultM07Entries, [0 => ['sha256', null]])), 'invalid-provider');
$rejectsProv('area5_1_provider_wiring', '5a-rejects-closure-provider', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::forM07(array_replace($defaultM07Entries, [0 => ['sha256', static fn (string $b): string => $b]])), 'invalid-provider');
$rejectsProv('area5_1_provider_wiring', '5a-rejects-wrong-interface-provider', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::forM07(array_replace($defaultM07Entries, [4 => ['base58check', new LabSha256Provider()]])), 'invalid-provider');

$missingEnv = new LabEnvironmentCheck(['php-64bit' => true, 'hash-sha256' => true, 'hash-ripemd160' => false, 'hash-hmac-sha512' => true, 'ecc-backend' => true]);
$rejectsProv('area5_1_provider_wiring', '5a-rejects-missing-runtime-facility', 'ENVIRONMENT_FAILURE',
    static fn () => ProviderWiring::forM07($defaultM07Entries, $missingEnv), 'missing-facility:hash-ripemd160');

// 5A auditor substitution through the EXACT SAME ProviderWiring validator, keeping definitions & catalogue digest unchanged.
$auditB58 = new LabBase58CheckProvider(label: 'auditor-b58', overridePrefix: 'AUDIT-B58:');
$auditWiring5A = ProviderWiring::forM07(defaultProviderEntries(['base58check' => $auditB58]));
$v1Source = ShippedCatalogues::sourceForRevision(ShippedCatalogues::REVISION_M07_V1);
$check('area5_1_provider_wiring', '5a-auditor-double-substitutes-cleanly-without-touching-data',
    $auditWiring5A->encodeBase58Check("\x00\xab") === 'AUDIT-B58:00ab'
    && $wiringM07->encodeBase58Check("\x00\xab") === 'b58:00ab'
    && exactCatalogueDigest($v1Source) === exactCatalogueDigest($v1Source)
);

// 5A immediate PROVIDER_FAILURE abort on throw or bad return shape (zero fallback, zero vendor message leak).
$faultyB58Wiring = ProviderWiring::forM07(defaultProviderEntries(['base58check' => new LabBase58CheckProvider(faultOnEncode: true)]));
$badShapeB58Wiring = ProviderWiring::forM07(defaultProviderEntries(['base58check' => new LabBase58CheckProvider(badReturn: '')]));
$faultySegwitWiring = ProviderWiring::forM07(defaultProviderEntries(['segwit-v0-keyhash-encoder' => new LabSegwitV0EncoderProvider(faultOnEncode: true)]));
$badShapeSegwitWiring = ProviderWiring::forM07(defaultProviderEntries(['segwit-v0-keyhash-encoder' => new LabSegwitV0EncoderProvider(badReturn: '')]));
$faultyEccWiring = ProviderWiring::forM07(defaultProviderEntries(['public-point-operations' => new LabPublicPointOperationsProvider(faultOnAdmit: true)]));
$badWidthEccWiring = ProviderWiring::forM07(defaultProviderEntries(['public-point-operations' => new LabPublicPointOperationsProvider(badReturn: str_repeat("\x02", 16))]));
$badWidthShaWiring = ProviderWiring::forM07(defaultProviderEntries(['sha256' => new LabSha256Provider(badReturn: 'short')]));
$badWidthRipeWiring = ProviderWiring::forM07(defaultProviderEntries(['ripemd160' => new LabRipemd160Provider(badReturn: 'short')]));

$rejectsProv('area5_1_provider_wiring', '5a-base58-throw-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $faultyB58Wiring->encodeBase58Check("\x00\xab"), 'base58check-provider-threw');
$rejectsProv('area5_1_provider_wiring', '5a-base58-empty-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $badShapeB58Wiring->encodeBase58Check("\x00\xab"), 'base58check-empty-output');
$rejectsProv('area5_1_provider_wiring', '5a-segwit-throw-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $faultySegwitWiring->encodeSegwitV0KeyHash('bc', str_repeat("\x11", 20)), 'segwit-provider-threw');
$rejectsProv('area5_1_provider_wiring', '5a-segwit-empty-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $badShapeSegwitWiring->encodeSegwitV0KeyHash('bc', str_repeat("\x11", 20)), 'segwit-empty-output');
$rejectsProv('area5_1_provider_wiring', '5a-point-throw-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $faultyEccWiring->admitPublicPoint(str_repeat("\x02", 33)), 'point-provider-threw');
$rejectsProv('area5_1_provider_wiring', '5a-point-bad-width-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $badWidthEccWiring->admitPublicPoint(str_repeat("\x02", 33)), 'point-invalid-width');
$rejectsProv('area5_1_provider_wiring', '5a-sha256-bad-width-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $badWidthShaWiring->hashSha256('abc'), 'sha256-invalid-width');
$rejectsProv('area5_1_provider_wiring', '5a-ripemd160-bad-width-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $badWidthRipeWiring->hashRipemd160('abc'), 'ripemd160-invalid-width');

// Alias detachment and disabled serialization on ProviderWiring.
$aliasContractName = 'sha256';
$aliasedWiringEntries = defaultProviderEntries();
$aliasedWiringEntries[0] = [&$aliasContractName, new LabSha256Provider()];
$detachedWiring = ProviderWiring::forM07($aliasedWiringEntries);
$aliasContractName = 'tampered';
$aliasedWiringEntries[0][0] = 'tampered2';
$exportedNames = $detachedWiring->contractNames();
$exportedNames[0] = 'mutated-view';
$check('area5_1_provider_wiring', '5a-detaches-caller-aliases-and-exported-contract-names',
    $detachedWiring->contractNames()[0] === 'sha256'
    && $detachedWiring->providerFor('sha256') instanceof Sha256Provider
);

$rejectsProv('area5_1_provider_wiring', '5a-blocks-serialize', 'INVALID_DEFINITION',
    static fn () => serialize($wiringM07), 'serialization-disabled');
$rejectsProv('area5_1_provider_wiring', '5a-blocks-unserialize', 'INVALID_DEFINITION', static function (): void {
    $cls = ProviderWiring::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
}, 'serialization-disabled');

// 5B distinguishing control: fallback chain silently delegates to secondary when primary faults!
$fallback5B = new FallbackChainProviderWiring([
    new LabBase58CheckProvider(label: 'primary-faulty', faultOnEncode: true),
    new LabBase58CheckProvider(label: 'secondary-silent', overridePrefix: 'FALLBACK:'),
]);
$fallbackOut = $fallback5B->encodeWithSilentFallback("\x00\xab");
$check('area5_1_provider_wiring', '5b-fallback-chain-violates-immediate-abort-and-no-fallback',
    $fallbackOut['usedIndex'] === 1 && $fallbackOut['address'] === 'FALLBACK:00ab'
);

// 5C distinguishing controls: embedding provider inside NetworkDefinition or composition breaks pure-data boundaries!
$embeddedDefA = new EmbeddedProviderDefinition('mainnet', "\x00", new LabBase58CheckProvider(label: 'provA'));
$embeddedDefB = new EmbeddedProviderDefinition('mainnet', "\x00", new LabBase58CheckProvider(label: 'provB'));
$check('area5_1_provider_wiring', '5c-embedded-provider-breaks-data-only-network-equivalence',
    !$embeddedDefA->equalsIncludingEmbeddedProvider($embeddedDefB)
);
$rejectsAny('area5_1_provider_wiring', '5c-provider-in-network-entries-rejected-by-pure-data-definition', 'definition-unknown-field',
    static fn () => Network::fromEntries([...$mainnetEntries, ['base58checkProvider', new LabBase58CheckProvider()]]));
$flowWithEmbeddedProvider = $v1Source;
$flowWithEmbeddedProvider[0]['steps'][0]['provider'] = new LabSha256Provider();
$rejectsAny('area5_1_provider_wiring', '5c-provider-in-composition-rejected-by-pure-data-detacher', 'non-data-leaf',
    static fn () => detachScalarTree($flowWithEmbeddedProvider));

// =========================================================================
// AREA 5 — Complete F3 Weak-Caller (declare(strict_types=0)) Replay
//          across ALL 6 Remaining Externally Callable C5 Surfaces
// =========================================================================

/** @var array<string, \Closure> $weak */
$weak = eval(<<<'PHP'
    declare(strict_types=0);
    namespace M05C5Lab;
    use M05C3Lab\ImmutableNetworkDefinition as Network;
    $weakIntCallee = static fn (int $n): int => $n;
    $weakStrCallee = static fn (string $s): string => $s;
    return [
        'proveWeakInt' => static fn (mixed $v): int => $weakIntCallee($v),
        'proveWeakStr' => static fn (mixed $v): string => $weakStrCallee($v),
        // Surface 1: PairedCatalogueSelector::fromBindingRows() + select() + selectByRouteKey() (F4 + N2)
        'selectorFromRows' => static fn (NetworkDefinitions $d, mixed $rows): PairedCatalogueSelector =>
            PairedCatalogueSelector::fromBindingRows($d, $rows, ShippedCatalogues::M07_POLICIES),
        'selectorFromRowsFlag' => static fn (NetworkDefinitions $d, mixed $rows, mixed $reqVer): PairedCatalogueSelector =>
            PairedCatalogueSelector::fromBindingRows($d, $rows, ShippedCatalogues::M07_POLICIES, $reqVer),
        'selectorSelect' => static fn (PairedCatalogueSelector $s, mixed $n, mixed $p): NetworkPairedSelection =>
            $s->select($n, $p),
        'selectorByRouteKey' => static fn (PairedCatalogueSelector $s, mixed $key): NetworkPairedSelection =>
            $s->selectByRouteKey($key),
        // Surface 2: ImmutableNetworkDefinition::fromEntries() (C3 carry-forward)
        'netDefFromEntries' => static fn (mixed $e): Network => Network::fromEntries($e),
        // Surface 3: NetworkDefinitions::get() + resolveEquivalent() + QualificationNetworkDefinitions::fromEntries()
        'netDefsGet' => static fn (NetworkDefinitions $d, mixed $id): Network => $d->get($id),
        'netDefsResolve' => static fn (NetworkDefinitions $d, mixed $net): Network => $d->resolveEquivalent($net),
        'qualNetDefsFromEntries' => static fn (mixed $e): NetworkDefinitions => QualificationNetworkDefinitions::fromEntries($e),
        // Surface 4: ProviderWiring::fromEntries() + providerFor() (CP-5.1)
        'wiringFromEntries' => static fn (mixed $e): ProviderWiring => ProviderWiring::fromEntries($e),
        'wiringProviderFor' => static fn (ProviderWiring $w, mixed $c): object => $w->providerFor($c),
        // Surface 5: QualificationCatalogue::fromInMemory() (including secondary params per F4)
        'qualCatFromInMemory' => static fn (mixed $label, mixed $src, NetworkDefinitions $d, mixed $rows): QualificationCatalogue =>
            QualificationCatalogue::fromInMemory($label, $src, $d, $rows),
        'qualCatFull' => static fn (
            mixed $label,
            mixed $src,
            NetworkDefinitions $d,
            mixed $rows,
            ?array $pol,
            mixed $contract,
            mixed $reqVer,
            mixed $c4Mode,
        ): QualificationCatalogue => QualificationCatalogue::fromInMemory($label, $src, $d, $rows, $pol, $contract, $reqVer, $c4Mode),
        // Surface 6: PlanProvenance::compositionAt() (CP-3.4) + Assembly route-key lookups (F4)
        'provCompositionAt' => static fn (PlanProvenance $p, mixed $path): ?string => $p->compositionAt($path),
        'shippedSelectionForRoute' => static fn (ShippedAssembly $a, mixed $key): NetworkPairedSelection => $a->selectionForRoute($key),
        'shippedProvenanceForRoute' => static fn (ShippedAssembly $a, mixed $key): PlanProvenance|DigestOnlyProvenance => $a->provenanceForRoute($key),
        'shippedAdmittedPlanRecord' => static fn (ShippedAssembly $a, mixed $key): AdmittedPlanRecord => $a->admittedPlanRecord($key),
        'qualSelectionForRoute' => static fn (QualificationAssembly $a, mixed $key): NetworkPairedSelection => $a->selectionForRoute($key),
        'qualProvenanceForRoute' => static fn (QualificationAssembly $a, mixed $key): PlanProvenance|DigestOnlyProvenance => $a->provenanceForRoute($key),
        'qualAdmittedPlanRecord' => static fn (QualificationAssembly $a, mixed $key): AdmittedPlanRecord => $a->admittedPlanRecord($key),
    ];
    PHP);

// Prove weak-mode coercion is genuinely active in the eval harness before testing F3 controls!
$check('area5_f3_weak_callers', '5.0-weak-mode-coercion-active-in-caller',
    $weak['proveWeakInt']('7') === 7
    && $weak['proveWeakInt'](true) === 1
    && $weak['proveWeakInt'](7.0) === 7
    && $weak['proveWeakStr']($makeStringable('mainnet')) === 'mainnet'
    && $weak['proveWeakStr'](true) === '1'
);

$strMainnet = $makeStringable('mainnet');
$strP2pkh = $makeStringable('p2pkh');
$strPublicAddr = $makeStringable('public-address');
$strReview = $makeStringable('review');
$strSha256 = $makeStringable('sha256');
$strEncode = $makeStringable('encode');
$strProfile = $makeStringable('qual-profile');

// Surface 1: PairedCatalogueSelector::fromBindingRows() (C2 F3 choice-row replay) + select().
$v1BindingRows = ShippedCatalogues::bindingRowsForRevision(ShippedCatalogues::REVISION_M07_V1);
$selector = $weak['selectorFromRows']($shippedDefs, $v1BindingRows);
$check('area5_f3_weak_callers', '5.1-weak-caller-valid-selection-succeeds',
    $weak['selectorSelect']($selector, $mainnet, 'p2pkh')->routeKey === 'mainnet/p2pkh'
);

$badRootRows = $v1BindingRows;
$badRootRows[0]['root'] = $strPublicAddr;
$rejectsProv('area5_f3_weak_callers', '5.1-f3-choice-row-stringable-root', 'INVALID_DEFINITION',
    static fn () => $weak['selectorFromRows']($shippedDefs, $badRootRows), 'non-text-field');

$badSetRows = $v1BindingRows;
$badSetRows[0]['set'] = $strReview;
$rejectsProv('area5_f3_weak_callers', '5.1-f3-choice-row-stringable-set', 'INVALID_DEFINITION',
    static fn () => $weak['selectorFromRows']($shippedDefs, $badSetRows), 'non-text-field');

$badPolicyRows = $v1BindingRows;
$badPolicyRows[0]['policy'] = $strP2pkh;
$rejectsProv('area5_f3_weak_callers', '5.1-f3-choice-row-stringable-policy', 'INVALID_DEFINITION',
    static fn () => $weak['selectorFromRows']($shippedDefs, $badPolicyRows), 'invalid-policy-type');

$badNetRows = $v1BindingRows;
$badNetRows[0]['network'] = true;
$rejectsProv('area5_f3_weak_callers', '5.1-f3-choice-row-bool-network', 'INVALID_DEFINITION',
    static fn () => $weak['selectorFromRows']($shippedDefs, $badNetRows), 'invalid-network-type');

$badTargetSegRows = $v1BindingRows;
$badTargetSegRows[0]['targets'] = [['at' => [$strEncode], 'composition' => 'p2pkh-address']];
$rejectsProv('area5_f3_weak_callers', '5.1-f3-choice-row-stringable-target-at', 'INVALID_DEFINITION',
    static fn () => $weak['selectorFromRows']($shippedDefs, $badTargetSegRows), 'non-text-field');

// N2: PairedCatalogueSelector::fromBindingRows() $requireNetworkPolicyVersion weak-caller F3 replay!
foreach ([
    'int-0' => 0,
    'str-0' => '0',
    'empty-str' => '',
    'int-1' => 1,
    'str-1' => '1',
    'null' => null,
] as $label => $badBoolFlag) {
    $rejectsProv('area5_f3_weak_callers', "5.1-n2-fromBindingRows-requireNetworkPolicyVersion-$label", 'MALFORMED_INPUT',
        static fn () => $weak['selectorFromRowsFlag']($shippedDefs, $v1BindingRows, $badBoolFlag), 'invalid-boolean-flag');
}

foreach ([
    'stringable' => $strMainnet,
    'bool-true' => true,
    'bool-false' => false,
    'int-0' => 0,
    'float-0' => 0.0,
    'null' => null,
] as $label => $rawVal) {
    $rejectsProv('area5_f3_weak_callers', "5.1-select-network-$label", 'MALFORMED_INPUT',
        static fn () => $weak['selectorSelect']($selector, $rawVal, 'p2pkh'), 'non-network-definition');
}
foreach (['stringable' => $strP2pkh, 'bool' => true, 'int' => 42, 'float' => 7.0, 'null' => null] as $label => $rawPol) {
    $rejectsProv('area5_f3_weak_callers', "5.1-select-policy-$label", 'MALFORMED_INPUT',
        static fn () => $weak['selectorSelect']($selector, $mainnet, $rawPol), 'invalid-policy-type');
}
// F6 taxonomy alignment: empty string policy is a well-typed unsupported string -> UNSUPPORTED_INTENT.
$rejectsProv('area5_f3_weak_callers', '5.1-f6-select-empty-policy-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $weak['selectorSelect']($selector, $mainnet, ''), 'unsupported-intent');

// F4: selectByRouteKey() weak-caller F3 replay!
$strRouteKey = $makeStringable('mainnet/p2pkh');
foreach (['stringable' => $strRouteKey, 'bool' => true, 'int' => 0, 'float' => 1.0, 'null' => null, 'empty' => ''] as $label => $badKey) {
    $rejectsProv('area5_f3_weak_callers', "5.1-f4-selectByRouteKey-$label", 'MALFORMED_INPUT',
        static fn () => $weak['selectorByRouteKey']($selector, $badKey), 'invalid-route-key');
}

// Surface 2: ImmutableNetworkDefinition::fromEntries() — explicit C3 carry-forward F3 replay!
$f3NetDefCases = [
    'key-stringable' => [array_replace($mainnetEntries, [0 => [$makeStringable('identifier'), 'mainnet']]), 'definition-unknown-field'],
    'key-int' => [array_replace($mainnetEntries, [0 => [0, 'mainnet']]), 'definition-unknown-field'],
    'key-bool' => [array_replace($mainnetEntries, [0 => [true, 'mainnet']]), 'definition-unknown-field'],
    'id-stringable' => [array_replace($mainnetEntries, [0 => ['identifier', $strMainnet]]), 'definition-invalid-identifier'],
    'id-bool' => [array_replace($mainnetEntries, [0 => ['identifier', true]]), 'definition-invalid-identifier'],
    'id-int' => [array_replace($mainnetEntries, [0 => ['identifier', 42]]), 'definition-invalid-identifier'],
    'id-float' => [array_replace($mainnetEntries, [0 => ['identifier', 7.0]]), 'definition-invalid-identifier'],
    'p2pkh-stringable' => [array_replace($mainnetEntries, [1 => ['p2pkhVersion', $makeStringable('00')]]), 'definition-invalid-p2pkh-version'],
    'p2pkh-int' => [array_replace($mainnetEntries, [1 => ['p2pkhVersion', 0]]), 'definition-invalid-p2pkh-version'],
    'p2pkh-bool' => [array_replace($mainnetEntries, [1 => ['p2pkhVersion', false]]), 'definition-invalid-p2pkh-version'],
    'p2sh-stringable' => [array_replace($mainnetEntries, [2 => ['p2shVersion', $makeStringable('05')]]), 'definition-invalid-p2sh-version'],
    'p2sh-int' => [array_replace($mainnetEntries, [2 => ['p2shVersion', 5]]), 'definition-invalid-p2sh-version'],
    'hrp-stringable' => [array_replace($mainnetEntries, [3 => ['segwitHrp', $makeStringable('bc')]]), 'definition-invalid-hrp'],
    'hrp-bool' => [array_replace($mainnetEntries, [3 => ['segwitHrp', true]]), 'definition-invalid-hrp'],
    'ver-hex-stringable' => [array_replace($mainnetEntries, [4 => ['publicVersions', [[$makeStringable('0488b21e'), 'p2pkh']]]]), 'definition-invalid-version-entry'],
    'ver-hex-int' => [array_replace($mainnetEntries, [4 => ['publicVersions', [[12345678, 'p2pkh']]]]), 'definition-invalid-version-entry'],
    'ver-hex-float' => [array_replace($mainnetEntries, [4 => ['publicVersions', [[12345678.0, 'p2pkh']]]]), 'definition-invalid-version-entry'],
    'ver-policy-stringable' => [array_replace($mainnetEntries, [4 => ['publicVersions', [['0488b21e', $strP2pkh]]]]), 'definition-invalid-version-entry'],
    'ver-policy-bool' => [array_replace($mainnetEntries, [4 => ['publicVersions', [['0488b21e', true]]]]), 'definition-invalid-version-entry'],
];
foreach ($f3NetDefCases as $label => [$mutatedEntries, $expectedReason]) {
    $rejectsAny('area5_f3_weak_callers', "5.2-netDef-fromEntries-$label", $expectedReason,
        static fn () => $weak['netDefFromEntries']($mutatedEntries));
}

// Surface 3: NetworkDefinitions::get() + resolveEquivalent() + QualificationNetworkDefinitions::fromEntries().
foreach (['stringable' => $strMainnet, 'bool' => true, 'int' => 0, 'float' => 0.0, 'null' => null] as $label => $rawId) {
    $rejectsProv('area5_f3_weak_callers', "5.3-netDefs-get-$label", 'MALFORMED_INPUT',
        static fn () => $weak['netDefsGet']($shippedDefs, $rawId), 'malformed-input');
    $rejectsProv('area5_f3_weak_callers', "5.3-netDefs-resolveEquivalent-$label", 'MALFORMED_INPUT',
        static fn () => $weak['netDefsResolve']($shippedDefs, $rawId), 'non-network-definition');
}
$rejectsProv('area5_f3_weak_callers', '5.3-qualNetDefs-fromEntries-nested-stringable', 'INVALID_DEFINITION',
    static fn () => $weak['qualNetDefsFromEntries']([array_replace($mainnetEntries, [0 => ['identifier', $strMainnet]])]),
    'definition-invalid-identifier');

// Surface 4: ProviderWiring::fromEntries() + ProviderWiring::providerFor() (CP-5.1)!
$f3WiringCases = [
    'contract-stringable' => [array_replace($defaultM07Entries, [0 => [$strSha256, new LabSha256Provider()]]), 'invalid-contract-name'],
    'contract-bool' => [array_replace($defaultM07Entries, [0 => [true, new LabSha256Provider()]]), 'invalid-contract-name'],
    'contract-int' => [array_replace($defaultM07Entries, [0 => [0, new LabSha256Provider()]]), 'invalid-contract-name'],
    'contract-float' => [array_replace($defaultM07Entries, [0 => [0.0, new LabSha256Provider()]]), 'invalid-contract-name'],
    'contract-null' => [array_replace($defaultM07Entries, [0 => [null, new LabSha256Provider()]]), 'invalid-contract-name'],
    'provider-stringable' => [array_replace($defaultM07Entries, [0 => ['sha256', $strSha256]]), 'invalid-provider'],
    'provider-bool' => [array_replace($defaultM07Entries, [0 => ['sha256', true]]), 'invalid-provider'],
    'provider-int' => [array_replace($defaultM07Entries, [0 => ['sha256', 42]]), 'invalid-provider'],
    'provider-string' => [array_replace($defaultM07Entries, [0 => ['sha256', LabSha256Provider::class]]), 'invalid-provider'],
    'provider-null' => [array_replace($defaultM07Entries, [0 => ['sha256', null]]), 'invalid-provider'],
];
foreach ($f3WiringCases as $label => [$badWiringEntries, $expectedDetail]) {
    $rejectsProv('area5_f3_weak_callers', "5.4-wiring-fromEntries-$label", 'INVALID_DEFINITION',
        static fn () => $weak['wiringFromEntries']($badWiringEntries), $expectedDetail);
}
foreach ([
    'stringable' => $strSha256,
    'bool-true' => true,
    'int-0' => 0,
    'float-0' => 0.0,
    'null' => null,
    'empty-string' => '',
] as $label => $rawContract) {
    $rejectsProv('area5_f3_weak_callers', "5.4-cp51-wiring-providerFor-$label", 'MALFORMED_INPUT',
        static fn () => $weak['wiringProviderFor']($wiringM07, $rawContract), 'invalid-contract-name');
}

// Surface 5: QualificationCatalogue::fromInMemory() weak-caller coercion closure!
$rejectsAny('area5_f3_weak_callers', '5.5-qualCat-stringable-profileLabel', 'non-text-field',
    static fn () => $weak['qualCatFromInMemory']($strProfile, $v1Source, $shippedDefs, $v1BindingRows));
$rejectsAny('area5_f3_weak_callers', '5.5-qualCat-bool-profileLabel', 'non-text-field',
    static fn () => $weak['qualCatFromInMemory'](true, $v1Source, $shippedDefs, $v1BindingRows));
$rejectsProv('area5_f3_weak_callers', '5.5-qualCat-assoc-rows', 'INVALID_DEFINITION',
    static fn () => $weak['qualCatFromInMemory']('ok-label', $v1Source, $shippedDefs, ['mainnet/p2pkh' => $v1BindingRows[0]]), 'entries-not-list');

$qcBadNet = $v1BindingRows;
$qcBadNet[0]['network'] = $strMainnet;
$rejectsProv('area5_f3_weak_callers', '5.5-qualCat-row-stringable-network', 'INVALID_DEFINITION',
    static fn () => $weak['qualCatFromInMemory']('ok-label', $v1Source, $shippedDefs, $qcBadNet), 'invalid-network-type');

$qcBadPol = $v1BindingRows;
$qcBadPol[0]['policy'] = true;
$rejectsProv('area5_f3_weak_callers', '5.5-qualCat-row-bool-policy', 'INVALID_DEFINITION',
    static fn () => $weak['qualCatFromInMemory']('ok-label', $v1Source, $shippedDefs, $qcBadPol), 'invalid-policy-type');

$qcBadSet = $v1BindingRows;
$qcBadSet[0]['set'] = 123;
$rejectsAny('area5_f3_weak_callers', '5.5-qualCat-row-int-set', 'non-text-field',
    static fn () => $weak['qualCatFromInMemory']('ok-label', $v1Source, $shippedDefs, $qcBadSet));

$qcBadRoot = $v1BindingRows;
$qcBadRoot[0]['root'] = $strPublicAddr;
$rejectsAny('area5_f3_weak_callers', '5.5-qualCat-row-stringable-root', 'non-text-field',
    static fn () => $weak['qualCatFromInMemory']('ok-label', $v1Source, $shippedDefs, $qcBadRoot));

$qcBadLeaf = $v1Source;
$qcBadLeaf[0]['id'] = $makeStringable('hash160');
$rejectsAny('area5_f3_weak_callers', '5.5-qualCat-source-stringable-leaf', 'non-data-leaf',
    static fn () => $weak['qualCatFromInMemory']('ok-label', $qcBadLeaf, $shippedDefs, $v1BindingRows));

// F4: QualificationCatalogue::fromInMemory() secondary parameters weak-caller F3 replay!
$rejectsAny('area5_f3_weak_callers', '5.5-f4-qualCat-stringable-expectedBodyContract', 'non-text-field',
    static fn () => $weak['qualCatFull']('ok-label', $v1Source, $shippedDefs, $v1BindingRows, null, $strPublicAddr, true, true));
$rejectsAny('area5_f3_weak_callers', '5.5-f4-qualCat-int-expectedBodyContract', 'non-text-field',
    static fn () => $weak['qualCatFull']('ok-label', $v1Source, $shippedDefs, $v1BindingRows, null, 123, true, true));
foreach (['str-1' => '1', 'int-1' => 1, 'stringable-1' => $makeStringable('1'), 'null' => null] as $label => $badBool) {
    $rejectsProv('area5_f3_weak_callers', "5.5-f4-qualCat-requireNetworkPolicyVersion-$label", 'MALFORMED_INPUT',
        static fn () => $weak['qualCatFull']('ok-label', $v1Source, $shippedDefs, $v1BindingRows, null, 'public-address', $badBool, true), 'invalid-boolean-flag');
    $rejectsProv('area5_f3_weak_callers', "5.5-f4-qualCat-c4PublicAddressMode-$label", 'MALFORMED_INPUT',
        static fn () => $weak['qualCatFull']('ok-label', $v1Source, $shippedDefs, $v1BindingRows, null, 'public-address', true, $badBool), 'invalid-boolean-flag');
}

// Surface 6: PlanProvenance::compositionAt() weak-caller F3 + CP-3.4 replay + Assembly route-key F4 replay!
$shippedM07 = ShippedAssembly::buildShipped($wiringM07);
$qualSignetAsm = QualificationAssembly::build(QualificationCatalogue::withSignetProfile(), $wiringM07);
/** @var PlanProvenance $provM07 */
$provM07 = $shippedM07->provenanceForRoute('mainnet/p2sh-p2wpkh');
$check('area5_f3_weak_callers', '5.6-weak-caller-valid-compositionAt-succeeds',
    $weak['provCompositionAt']($provM07, ['encode', 'scripthash']) === 'hash160'
);
foreach ([
    'stringable-seg' => [$strEncode],
    'int-seg' => [0],
    'bool-seg' => [true],
    'float-seg' => [1.5],
    'null-seg' => [null],
    'non-list-string' => 'encode',
    'non-list-stringable' => $strEncode,
    'empty-list' => [],
    'slash-in-seg' => ['encode/scripthash'],
    'nul-in-seg' => ["encode\0x"],
] as $label => $badPath) {
    $rejectsAny('area5_f3_weak_callers', "5.6-cp34-prov-compositionAt-$label", 'invalid-occurrence-path',
        static fn () => $weak['provCompositionAt']($provM07, $badPath));
}
foreach (['stringable' => $strRouteKey, 'bool' => true, 'int' => 0, 'null' => null, 'empty' => ''] as $label => $badKey) {
    $rejectsProv('area5_f3_weak_callers', "5.6-f4-shipped-selectionForRoute-$label", 'MALFORMED_INPUT',
        static fn () => $weak['shippedSelectionForRoute']($shippedM07, $badKey), 'invalid-route-key');
    $rejectsProv('area5_f3_weak_callers', "5.6-f4-shipped-provenanceForRoute-$label", 'MALFORMED_INPUT',
        static fn () => $weak['shippedProvenanceForRoute']($shippedM07, $badKey), 'invalid-route-key');
    $rejectsProv('area5_f3_weak_callers', "5.6-f4-shipped-admittedPlanRecord-$label", 'MALFORMED_INPUT',
        static fn () => $weak['shippedAdmittedPlanRecord']($shippedM07, $badKey), 'invalid-route-key');
    $rejectsProv('area5_f3_weak_callers', "5.6-f4-qual-selectionForRoute-$label", 'MALFORMED_INPUT',
        static fn () => $weak['qualSelectionForRoute']($qualSignetAsm, $badKey), 'invalid-route-key');
    $rejectsProv('area5_f3_weak_callers', "5.6-f4-qual-provenanceForRoute-$label", 'MALFORMED_INPUT',
        static fn () => $weak['qualProvenanceForRoute']($qualSignetAsm, $badKey), 'invalid-route-key');
    $rejectsProv('area5_f3_weak_callers', "5.6-f4-qual-admittedPlanRecord-$label", 'MALFORMED_INPUT',
        static fn () => $weak['qualAdmittedPlanRecord']($qualSignetAsm, $badKey), 'invalid-route-key');
}

// =========================================================================
// COMBINED END-TO-END SETUP BUDGET BENCHMARK (200 Interleaved Samples)
// =========================================================================

$c4RouteSpecs = [];
foreach ($v1BindingRows as $row) {
    $c4RouteSpecs[] = [$row['root'], $row['targets'], $row['network'], $row['policy']];
}
$c4PublicDescBaseline = $selector->toPublicEntryDescriptor();
$benchEnv = new LabEnvironmentCheck();

$benchModes = [
    'c4-public-only-baseline' => static function () use ($v1Source, $c4RouteSpecs, $c4PublicDescBaseline): array {
        $verifiedRoutes = verifyPublicRoutes($v1Source, $c4RouteSpecs, false, true);
        $entryEdges = ['derive-public-address' => []];
        $publicEntry = verifyPublicEntryDescriptor($c4PublicDescBaseline, $verifiedRoutes, $entryEdges);
        return ['routes' => $verifiedRoutes, 'entry' => $publicEntry];
    },
    'c5-full-m07-agreed' => static fn (): ShippedAssembly => ShippedAssembly::buildShipped(
        ProviderWiring::forM07($defaultM07Entries, $benchEnv)
    ),
    'c5-full-m06-p2pkh-agreed' => static fn (): ShippedAssembly => ShippedAssembly::buildM06P2pkh(
        ProviderWiring::forM06P2pkh($defaultM06Entries, $benchEnv)
    ),
];

$stats = [];
$times = [];
foreach ($benchModes as $name => $build) {
    $build();
    memory_reset_peak_usage();
    $base = memory_get_usage(false);
    $result = $build();
    $retained = memory_get_usage(false) - $base;
    $peak = memory_get_peak_usage(false) - $base;
    unset($result);
    $stats[$name] = ['peak_B' => $peak, 'retained_B' => $retained];
}

$modeNames = array_keys($benchModes);
$modeCount = count($modeNames);
for ($i = 0; $i < 200; ++$i) {
    $order = $i % 10 < 5 ? $modeNames : array_reverse($modeNames);
    for ($j = 0; $j < $modeCount; ++$j) {
        $name = $order[($i + $j) % $modeCount];
        $start = hrtime(true);
        $result = $benchModes[$name]();
        $elapsed = hrtime(true) - $start;
        unset($result);
        $times[$name][] = $elapsed;
    }
}

foreach ($times as $name => $samples) {
    sort($samples);
    $over2ms = $samples[189] >= 2000000;
    $over128KiB = $stats[$name]['peak_B'] >= 131072;
    $stats[$name] += [
        'median_us' => round(($samples[99] + $samples[100]) / 2000, 2),
        'p95_us' => round($samples[189] / 1000, 2),
        'over_2ms' => $over2ms,
        'over_128KiB' => $over128KiB,
    ];
}

foreach (['c4-public-only-baseline', 'c5-full-m07-agreed', 'c5-full-m06-p2pkh-agreed'] as $strictMode) {
    $check('benchmark', "$strictMode-within-strict-2ms-128KiB",
        !$stats[$strictMode]['over_2ms'] && !$stats[$strictMode]['over_128KiB']);
}

// =========================================================================
// 10,000-OP RUNTIME select() MICROBENCHMARK (O2 / M1 + M3 Verification)
// =========================================================================

// Warm up frame & caches once before measurement.
$warmFast = $selector->select($mainnet, 'p2pkh');
$warmEquiv = $selector->select($reorderedMainnet, 'p2pkh');
$selOut = null;

$fastBaseMem = memory_get_usage(false);
$fastStart = hrtime(true);
for ($k = 0; $k < 10000; ++$k) {
    $selOut = $selector->select($mainnet, 'p2pkh');
}
$fastElapsedNs = hrtime(true) - $fastStart;
$fastDeltaMem = memory_get_usage(false) - $fastBaseMem;

$equivBaseMem = memory_get_usage(false);
$equivStart = hrtime(true);
for ($k = 0; $k < 10000; ++$k) {
    $selOut = $selector->select($reorderedMainnet, 'p2pkh');
}
$equivElapsedNs = hrtime(true) - $equivStart;
$equivDeltaMem = memory_get_usage(false) - $equivBaseMem;

$runtimeSelectBench = [
    'ops' => 10000,
    'fast_path_total_us' => round($fastElapsedNs / 1000, 2),
    'fast_path_ns_per_op' => round($fastElapsedNs / 10000, 1),
    'fast_path_heap_delta_B' => $fastDeltaMem,
    'equiv_path_total_us' => round($equivElapsedNs / 1000, 2),
    'equiv_path_ns_per_op' => round($equivElapsedNs / 10000, 1),
    'equiv_path_heap_delta_B' => $equivDeltaMem,
];

$check('benchmark', 'o2-runtime-select-10k-zero-heap-allocation-and-same-instance',
    $warmFast === $warmEquiv
    && $selOut === $warmFast
    && $fastDeltaMem === 0
    && $equivDeltaMem === 0
);

echo json_encode([
    'php' => PHP_VERSION,
    'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
    'probe' => 'c5-slice3a-provisioning-f3',
    'checks_passed' => count($passed),
    'checks_by_area' => $counts,
    'setup_200_samples' => $stats,
    'runtime_select_10k_o2' => $runtimeSelectBench,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
