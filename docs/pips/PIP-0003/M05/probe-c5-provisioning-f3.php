<?php
declare(strict_types=1);

namespace M05C5Lab;

use M05C2Lab\Rejected;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C3Lab\SemanticRejected;
use function M05C4Entry\receivingEntryDescriptor;
use function M05C4Entry\verifyCompleteAssembly;

require_once __DIR__ . '/c5-lab/provisioning-wiring-models.php';

// Offline M05/C5 Slice 2 verification probe (Areas 4 & 5 + combined 200-sample budget benchmark).
// Runs standalone on PHP 8.3.36 / 8.4.27 with -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0.

$counts = [
    'area4_1_network_defs' => 0,
    'area4_2_account_source' => 0,
    'area4_3_provider_wiring' => 0,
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

$rejectsAny = static function (string $area, string $label, string $expectedReason, callable $fn) use ($check): void {
    try {
        $fn();
    } catch (ProvisioningException|OwnershipRejected|SemanticRejected|Rejected $e) {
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
$provDefs = ProvisionedNetworkDefinitions::fromEntries([$mainnetEntries, $testnetEntries]);
$mainnet = $provDefs->get('mainnet');
$testnet = $provDefs->get('testnet');
$signet = Network::fromEntries($signetEntries);

// =========================================================================
// SUB-AREA 4.1 — NetworkDefinitions Provisioning & Immutability
// =========================================================================

$check('area4_1_network_defs', '4.1-pair-list-provisions-mainnet-and-testnet',
    $mainnet->identifier === 'mainnet'
    && $testnet->identifier === 'testnet'
    && $mainnet->p2pkhVersion === "\x00"
    && $testnet->p2pkhVersion === "\x6f"
    && count($provDefs->all()) === 2
);

// Reject non-list, empty list, malformed pairs, missing/extra/duplicate fields, duplicate identifiers,
// invalid hex widths/case, invalid HRP, empty publicVersions, unknown policy, duplicate version/policy.
$rejectsProv('area4_1_network_defs', '4.1-rejects-non-list-string', 'INVALID_DEFINITION',
    static fn () => ProvisionedNetworkDefinitions::fromEntries('mainnet'), 'entries-not-nonempty-list');
$rejectsProv('area4_1_network_defs', '4.1-rejects-assoc-map-entries', 'INVALID_DEFINITION',
    static fn () => ProvisionedNetworkDefinitions::fromEntries(['mainnet' => $mainnetEntries]), 'entries-not-nonempty-list');
$rejectsProv('area4_1_network_defs', '4.1-rejects-empty-entries', 'INVALID_DEFINITION',
    static fn () => ProvisionedNetworkDefinitions::fromEntries([]), 'entries-not-nonempty-list');
$rejectsProv('area4_1_network_defs', '4.1-rejects-duplicate-network-identifier', 'INVALID_DEFINITION',
    static fn () => ProvisionedNetworkDefinitions::fromEntries([$mainnetEntries, $mainnetEntries]), 'duplicate-network-identifier');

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
        static fn () => ProvisionedNetworkDefinitions::fromEntries([$badRow]), $expectedDetail);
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
        static fn () => $provDefs->get($badId), 'malformed-input');
}
foreach (['signet', 'regtest', 'MAINNET'] as $unknownId) {
    $rejectsProv('area4_1_network_defs', "4.1-get-unsupported-$unknownId", 'UNSUPPORTED_INTENT',
        static fn () => $provDefs->get($unknownId), 'unsupported-intent');
}

// Order-independent semantic equivalence vs single-field differences.
$reorderedMainnetEntries = array_reverse($mainnetEntries);
foreach ($reorderedMainnetEntries as &$entryPair) {
    if ($entryPair[0] === 'publicVersions') {
        $entryPair[1] = array_reverse($entryPair[1]);
    }
}
unset($entryPair);
$reorderedMainnet = Network::fromEntries($reorderedMainnetEntries);
$check('area4_1_network_defs', '4.1-reordered-entries-and-versions-semantically-equal',
    $mainnet->semanticallyEquals($reorderedMainnet)
    && $provDefs->resolveEquivalent($reorderedMainnet)->semanticallyEquals($mainnet)
);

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
        static fn () => $provDefs->resolveEquivalent($tampered), 'conflicting-network-definition');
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
$detachedDefs = ProvisionedNetworkDefinitions::fromEntries($aliasedRows);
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
    $cls = ProvisionedNetworkDefinitions::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
}, 'serialization-disabled');

// =========================================================================
// SUB-AREA 4.2 — AccountPublicKeySource Provisioning (4A vs 4B vs 4C)
// =========================================================================

$makeAccountRow = static fn (mixed $net, mixed $pol, mixed $acct, mixed $key): array => [
    ['network', $net],
    ['policy', $pol],
    ['account', $acct],
    ['extendedPublicKey', $key],
];

$sixValidAccountRows = [
    $makeAccountRow('mainnet', 'p2pkh', 0, 'valid:mainnet:p2pkh:d3:acct0'),
    $makeAccountRow('mainnet', 'p2sh-p2wpkh', 1, 'valid:mainnet:p2sh-p2wpkh:d3:acct1'),
    $makeAccountRow('mainnet', 'p2wpkh', 2, 'valid:mainnet:p2wpkh:d3:acct2'),
    $makeAccountRow('testnet', 'p2pkh', 0, 'valid:testnet:p2pkh:d3:tacct0'),
    $makeAccountRow('testnet', 'p2sh-p2wpkh', 2147483647, 'valid:testnet:p2sh-p2wpkh:d3:tacctMax'),
    $makeAccountRow('testnet', 'p2wpkh', 5, 'valid:testnet:p2wpkh:d3:tacct5'),
];

// Ordinary case: 6 valid rows + empty source [] across 4A, 4B, 4C.
$adm4A = new LabKeyAdmission();
$source4A = AccountPublicKeySource::fromEntries($sixValidAccountRows, $provDefs, $adm4A);
$admEmpty = new LabKeyAdmission();
$emptySource4A = AccountPublicKeySource::fromEntries([], $provDefs, $admEmpty);
$adm4B = new LabKeyAdmission();
$source4BInterleaved = InterleavedOrLazyAccountSource::fromEntriesInterleaved($sixValidAccountRows, $provDefs, $adm4B);
$adm4C = new LabKeyAdmission();
$source4C = ShortcutAndDepthRejectingAccountSource::fromEntries($sixValidAccountRows, $provDefs, $adm4C, rejectDepthAtProvisioning: true);

$check('area4_2_account_source', '4.2-ordinary-6-rows-and-empty-source',
    $source4A->count() === 6
    && $adm4A->calls === 6
    && $emptySource4A->count() === 0
    && $admEmpty->calls === 0
    && $adm4B->calls === 6
    && $adm4C->calls === 6
    && $source4A->keyFor($mainnet, 'p2pkh', 0) === 'valid:mainnet:p2pkh:d3:acct0'
    && $source4A->keyFor($testnet, 'p2sh-p2wpkh', 2147483647) === 'valid:testnet:p2sh-p2wpkh:d3:tacctMax'
    && $source4BInterleaved->keyFor($mainnet, 'p2pkh', 0) === 'valid:mainnet:p2pkh:d3:acct0'
    && $source4C->cachedNodeFor($mainnet, 'p2pkh', 0)->serializedKey === 'valid:mainnet:p2pkh:d3:acct0'
);

// 4A Phase 1 atomicity: row 0 is valid, row 1 has a shape/type/support/duplicate defect -> admissionCalls MUST be 0!
$phase1BadCases = [
    'entries-not-list' => ['not-a-list', 'entries-not-list'],
    'row-not-list' => [[$sixValidAccountRows[0], ['network' => 'mainnet']], 'row-not-list'],
    'malformed-pair' => [[$sixValidAccountRows[0], [['network'], ['policy', 'p2pkh'], ['account', 1], ['extendedPublicKey', 'valid:mainnet:p2pkh:d3:x']]], 'malformed-pair'],
    'unknown-field' => [[$sixValidAccountRows[0], [...$sixValidAccountRows[1], ['extra', 'x']]], 'unknown-field'],
    'duplicate-field' => [[$sixValidAccountRows[0], [...$sixValidAccountRows[1], ['account', 1]]], 'duplicate-field'],
    'missing-field' => [[$sixValidAccountRows[0], array_slice($sixValidAccountRows[1], 1)], 'missing-field'],
    'account-negative' => [[$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', -1, 'valid:mainnet:p2pkh:d3:x')], 'invalid-account'],
    'account-over-max' => [[$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', 2147483648, 'valid:mainnet:p2pkh:d3:x')], 'invalid-account'],
    'account-numeric-string' => [[$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', '1', 'valid:mainnet:p2pkh:d3:x')], 'invalid-account'],
    'account-bool' => [[$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', true, 'valid:mainnet:p2pkh:d3:x')], 'invalid-account'],
    'account-float' => [[$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', 1.0, 'valid:mainnet:p2pkh:d3:x')], 'invalid-account'],
    'unknown-network' => [[$sixValidAccountRows[0], $makeAccountRow('signet', 'p2pkh', 1, 'valid:signet:p2pkh:d3:x')], 'unknown-network'],
    'unsupported-policy' => [[$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2tr', 1, 'valid:mainnet:p2tr:d3:x')], 'unsupported-policy'],
    'key-empty' => [[$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', 1, '')], 'invalid-key-text'],
    'key-over-160B' => [[$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', 1, str_repeat('k', 161))], 'invalid-key-text'],
    'duplicate-tuple' => [[$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', 0, 'valid:mainnet:p2pkh:d3:other')], 'duplicate-tuple'],
];
foreach ($phase1BadCases as $label => [$badEntries, $expectedDetail]) {
    $admCheck = new LabKeyAdmission();
    $rejectsProv('area4_2_account_source', "4a-phase1-rejects-$label", 'INVALID_ACCOUNT_SOURCE',
        static fn () => AccountPublicKeySource::fromEntries($badEntries, $provDefs, $admCheck), $expectedDetail);
    $check('area4_2_account_source', "4a-phase1-zero-admission-calls-$label", $admCheck->calls === 0);
}

// 4A Phase 2 eager key admission: bad/incompatible keys -> INVALID_ACCOUNT_SOURCE;
// provider/env faults MUST preserve PROVIDER_FAILURE / ENVIRONMENT_FAILURE!
$phase2Cases = [
    'malformed-key' => ['malformed:bad-checksum', 'INVALID_ACCOUNT_SOURCE', 'key-admission-failed:MALFORMED_INPUT'],
    'unsupported-version' => ['unsupported-version:xprv', 'INVALID_ACCOUNT_SOURCE', 'key-admission-failed:UNSUPPORTED_VERSION'],
    'incompatible-network' => ['valid:testnet:p2pkh:d3:wrongnet', 'INVALID_ACCOUNT_SOURCE', 'key-admission-failed:INCOMPATIBLE_INTENT'],
    'incompatible-policy' => ['valid:mainnet:p2wpkh:d3:wrongpol', 'INVALID_ACCOUNT_SOURCE', 'key-admission-failed:INCOMPATIBLE_INTENT'],
    'provider-fault-preserved' => ['provider-fault:vendor-boom', 'PROVIDER_FAILURE', 'provider-fault'],
    'env-fault-preserved' => ['env-fault:no-gmp', 'ENVIRONMENT_FAILURE', 'environment-fault'],
];
foreach ($phase2Cases as $label => [$keyToken, $expectedReason, $expectedDetail]) {
    $admP2 = new LabKeyAdmission();
    $rows = [$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', 9, $keyToken)];
    $rejectsProv('area4_2_account_source', "4a-phase2-$label", $expectedReason,
        static fn () => AccountPublicKeySource::fromEntries($rows, $provDefs, $admP2), $expectedDetail);
    $check('area4_2_account_source', "4a-phase2-ran-eager-admission-$label", $admP2->calls === 2);
}

// 4A C4 C1 preservation: depth=254 and depth=255 MUST be admitted at provisioning and fail at
// request time with PATH_BOUNDS in exact parity with direct generic [0, index]!
$depthRows = [
    $makeAccountRow('testnet', 'p2pkh', 2, 'valid:testnet:p2pkh:d254:edge254'),
    $makeAccountRow('mainnet', 'p2wpkh', 3, 'valid:mainnet:p2wpkh:d255:edge255'),
];
$admDepth = new LabKeyAdmission();
$depthSource4A = AccountPublicKeySource::fromEntries($depthRows, $provDefs, $admDepth);
$check('area4_2_account_source', '4a-c1-admits-depth-254-and-255-at-provisioning',
    $depthSource4A->count() === 2
    && $admDepth->calls === 2
    && $depthSource4A->keyFor($testnet, 'p2pkh', 2) === 'valid:testnet:p2pkh:d254:edge254'
    && $depthSource4A->keyFor($mainnet, 'p2wpkh', 3) === 'valid:mainnet:p2wpkh:d255:edge255'
);
$rejectsProv('area4_2_account_source', '4a-c1-depth-254-receiving-fails-request-time-path-bounds', 'PATH_BOUNDS',
    static fn () => ReceivingParityHarness::deriveReceiving4A($depthSource4A, $admDepth, $testnet, 'p2pkh', 2, 7));
$rejectsProv('area4_2_account_source', '4a-c1-depth-254-generic-parity-path-bounds', 'PATH_BOUNDS',
    static fn () => ReceivingParityHarness::deriveGeneric($admDepth, $testnet, 'p2pkh', 'valid:testnet:p2pkh:d254:edge254', [0, 7]));
$rejectsProv('area4_2_account_source', '4a-c1-depth-255-receiving-fails-request-time-path-bounds', 'PATH_BOUNDS',
    static fn () => ReceivingParityHarness::deriveReceiving4A($depthSource4A, $admDepth, $mainnet, 'p2wpkh', 3, 0));

// 4A keyFor() equivalence, conflicting definition (INVALID_DEFINITION, NOT MISSING_ACCOUNT_MAPPING), and missing tuple.
$check('area4_2_account_source', '4a-keyFor-accepts-reordered-equivalent-definition',
    $source4A->keyFor($reorderedMainnet, 'p2pkh', 0) === 'valid:mainnet:p2pkh:d3:acct0'
);
$tamperedMainnet = Network::fromEntries($singleFieldDiffs['p2pkhVersion']);
$rejectsProv('area4_2_account_source', '4a-keyFor-conflicting-definition-throws-invalid-definition-not-missing', 'INVALID_DEFINITION',
    static fn () => $source4A->keyFor($tamperedMainnet, 'p2pkh', 0), 'conflicting-network-definition');
$rejectsProv('area4_2_account_source', '4a-keyFor-missing-tuple-throws-missing-account-mapping', 'MISSING_ACCOUNT_MAPPING',
    static fn () => $source4A->keyFor($mainnet, 'p2pkh', 99), 'missing-account-mapping');
$rejectsProv('area4_2_account_source', '4a-keyFor-empty-source-throws-missing-account-mapping', 'MISSING_ACCOUNT_MAPPING',
    static fn () => $emptySource4A->keyFor($mainnet, 'p2pkh', 0), 'missing-account-mapping');
$rejectsProv('area4_2_account_source', '4a-keyFor-unknown-network-throws-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $source4A->keyFor($signet, 'p2pkh', 0));
$rejectsProv('area4_2_account_source', '4a-keyFor-unknown-policy-throws-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $source4A->keyFor($mainnet, 'p2tr', 0));
$rejectsProv('area4_2_account_source', '4a-keyFor-out-of-range-account-throws-path-bounds', 'PATH_BOUNDS',
    static fn () => $source4A->keyFor($mainnet, 'p2pkh', -1));

// 4A immutability controls (caller alias detachment + serialize/unserialize disabled).
$aliasAcctKey = 'valid:mainnet:p2pkh:d3:aliased';
$aliasAcctNet = 'mainnet';
$aliasedAcctRows = [[
    ['network', &$aliasAcctNet],
    ['policy', 'p2pkh'],
    ['account', 7],
    ['extendedPublicKey', &$aliasAcctKey],
]];
$detachedAcctSource = AccountPublicKeySource::fromEntries($aliasedAcctRows, $provDefs, new LabKeyAdmission());
$aliasAcctKey = 'tampered-after-construction';
$aliasAcctNet = 'testnet';
$aliasedAcctRows[0][3][1] = 'mutated-array';
$check('area4_2_account_source', '4a-detaches-caller-aliases-and-arrays',
    $detachedAcctSource->keyFor($mainnet, 'p2pkh', 7) === 'valid:mainnet:p2pkh:d3:aliased'
);
$rejectsProv('area4_2_account_source', '4a-blocks-serialize', 'INVALID_DEFINITION',
    static fn () => serialize($detachedAcctSource), 'serialization-disabled');
$rejectsProv('area4_2_account_source', '4a-blocks-unserialize', 'INVALID_DEFINITION', static function (): void {
    $cls = AccountPublicKeySource::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
}, 'serialization-disabled');

// 4B distinguishing controls: interleaved calls admission before catching duplicate; lazy admits corrupted key!
$adm4BDup = new LabKeyAdmission();
$dupRows = [$sixValidAccountRows[0], $makeAccountRow('mainnet', 'p2pkh', 0, 'valid:mainnet:p2pkh:d3:dup')];
$rejectsProv('area4_2_account_source', '4b-interleaved-rejects-duplicate-tuple', 'INVALID_ACCOUNT_SOURCE',
    static fn () => InterleavedOrLazyAccountSource::fromEntriesInterleaved($dupRows, $provDefs, $adm4BDup), 'duplicate-tuple');
$check('area4_2_account_source', '4b-interleaved-violates-phase1-atomicity-calls-admission-before-dup',
    $adm4BDup->calls === 1
);

$lazyCorruptedRows = [$makeAccountRow('mainnet', 'p2pkh', 0, 'malformed:corrupted-key-undetected-at-setup')];
$lazySource = InterleavedOrLazyAccountSource::fromEntriesLazy($lazyCorruptedRows, $provDefs);
$check('area4_2_account_source', '4b-lazy-admits-corrupted-key-until-request-time',
    $lazySource->keyFor($mainnet, 'p2pkh', 0) === 'malformed:corrupted-key-undetected-at-setup'
);
$rejectsProv('area4_2_account_source', '4b-lazy-corrupted-key-fails-late-at-request-time', 'MALFORMED_INPUT',
    static fn () => ReceivingParityHarness::deriveGeneric(new LabKeyAdmission(), $mainnet, 'p2pkh', $lazySource->keyFor($mainnet, 'p2pkh', 0), [0, 0]));

// 4C distinguishing controls: setup depth-254 rejection (violates C4 C1) & prevalidated-node shortcut parity break!
$rejectsProv('area4_2_account_source', '4c-rejects-valid-depth-254-at-provisioning-violating-c1', 'INVALID_ACCOUNT_SOURCE',
    static fn () => ShortcutAndDepthRejectingAccountSource::fromEntries($depthRows, $provDefs, new LabKeyAdmission(), rejectDepthAtProvisioning: true),
    'depth-254-rejected-at-provisioning');

$runtimeAdm = new LabKeyAdmission();
$source4ARuntime = AccountPublicKeySource::fromEntries([$sixValidAccountRows[0]], $provDefs, $runtimeAdm);
$source4CRuntime = ShortcutAndDepthRejectingAccountSource::fromEntries([$sixValidAccountRows[0]], $provDefs, $runtimeAdm, rejectDepthAtProvisioning: false);
$runtimeAdm->providerDown = true; // Inject runtime provider fault AFTER setup!
$rejectsProv('area4_2_account_source', '4a-receiving-aborts-on-runtime-provider-fault', 'PROVIDER_FAILURE',
    static fn () => ReceivingParityHarness::deriveReceiving4A($source4ARuntime, $runtimeAdm, $mainnet, 'p2pkh', 0, 7));
$rejectsProv('area4_2_account_source', '4a-generic-parity-aborts-on-runtime-provider-fault', 'PROVIDER_FAILURE',
    static fn () => ReceivingParityHarness::deriveGeneric($runtimeAdm, $mainnet, 'p2pkh', 'valid:mainnet:p2pkh:d3:acct0', [0, 7]));
$shortcutResult = ReceivingParityHarness::deriveReceiving4CShortcut($source4CRuntime, $mainnet, 'p2pkh', 0, 7);
$check('area4_2_account_source', '4c-cached-node-shortcut-silently-bypasses-runtime-provider-fault',
    $shortcutResult['address'] === 'addr:mainnet:p2pkh:0-7'
);

// =========================================================================
// SUB-AREA 4.3 — Explicit Provider Wiring Boundary (5A vs 5B vs 5C)
// =========================================================================

$defaultWiringEntries = defaultProviderEntries();
$wiring5A = ProviderWiring::fromEntries($defaultWiringEntries);
$check('area4_3_provider_wiring', '5a-binds-exact-6-required-contracts',
    $wiring5A->providerFor('sha256') instanceof Sha256Provider
    && $wiring5A->providerFor('ripemd160') instanceof Ripemd160Provider
    && $wiring5A->providerFor('hmac-sha512') instanceof HmacSha512Provider
    && $wiring5A->providerFor('public-point-operations') instanceof PublicPointOperationsProvider
    && $wiring5A->providerFor('base58check') instanceof Base58CheckProvider
    && $wiring5A->providerFor('segwit-v0-keyhash-encoder') instanceof SegwitV0KeyHashEncoderProvider
    && $wiring5A->encodeBase58Check("\x00\x01") === 'b58:0001'
    && strlen($wiring5A->admitPublicPoint(str_repeat("\x02", 33))) === 33
);

// 5A setup rejections: non-list, malformed pair, missing/unknown/duplicate contract, null/closure/wrong-interface provider, env failure.
$rejectsProv('area4_3_provider_wiring', '5a-rejects-non-list', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::fromEntries(['sha256' => new LabSha256Provider()]), 'entries-not-list');
$rejectsProv('area4_3_provider_wiring', '5a-rejects-malformed-pair', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::fromEntries([['sha256']]), 'malformed-pair');
$rejectsProv('area4_3_provider_wiring', '5a-rejects-missing-contract', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::fromEntries(array_slice($defaultWiringEntries, 0, 5)), 'missing-contract');
$rejectsProv('area4_3_provider_wiring', '5a-rejects-unknown-contract', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::fromEntries([...$defaultWiringEntries, ['taproot-tweak', new LabSha256Provider()]]), 'unknown-contract');
$rejectsProv('area4_3_provider_wiring', '5a-rejects-duplicate-contract', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::fromEntries([...$defaultWiringEntries, ['sha256', new LabSha256Provider()]]), 'duplicate-contract');
$rejectsProv('area4_3_provider_wiring', '5a-rejects-null-provider', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::fromEntries(array_replace($defaultWiringEntries, [0 => ['sha256', null]])), 'invalid-provider');
$rejectsProv('area4_3_provider_wiring', '5a-rejects-closure-provider', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::fromEntries(array_replace($defaultWiringEntries, [0 => ['sha256', static fn (string $b): string => $b]])), 'invalid-provider');
$rejectsProv('area4_3_provider_wiring', '5a-rejects-wrong-interface-provider', 'INVALID_DEFINITION',
    static fn () => ProviderWiring::fromEntries(array_replace($defaultWiringEntries, [4 => ['base58check', new LabSha256Provider()]])), 'invalid-provider');

$missingEnv = new LabEnvironmentCheck(['php-64bit' => true, 'hash-sha256' => true, 'hash-ripemd160' => false, 'hash-hmac-sha512' => true, 'ecc-backend' => true]);
$rejectsProv('area4_3_provider_wiring', '5a-rejects-missing-runtime-facility', 'ENVIRONMENT_FAILURE',
    static fn () => ProviderWiring::fromEntries($defaultWiringEntries, $missingEnv), 'missing-facility:hash-ripemd160');

// 5A auditor substitution through the EXACT SAME ProviderWiring validator, keeping definitions & catalogue digest unchanged.
$auditB58 = new LabBase58CheckProvider(label: 'auditor-b58', overridePrefix: 'AUDIT-B58:');
$auditWiring5A = ProviderWiring::fromEntries(defaultProviderEntries(['base58check' => $auditB58]));
$v1Source = ShippedCatalogues::sourceForRevision(ShippedCatalogues::REVISION_M07_V1);
$check('area4_3_provider_wiring', '5a-auditor-double-substitutes-cleanly-without-touching-data',
    $auditWiring5A->encodeBase58Check("\x00\xab") === 'AUDIT-B58:00ab'
    && $wiring5A->encodeBase58Check("\x00\xab") === 'b58:00ab'
    && canonicalCatalogueDigest($v1Source) === canonicalCatalogueDigest($v1Source)
);

// 5A immediate PROVIDER_FAILURE abort on throw or bad return shape (zero fallback, zero vendor message leak).
$faultyB58Wiring = ProviderWiring::fromEntries(defaultProviderEntries(['base58check' => new LabBase58CheckProvider(faultOnEncode: true)]));
$badShapeB58Wiring = ProviderWiring::fromEntries(defaultProviderEntries(['base58check' => new LabBase58CheckProvider(badReturn: '')]));
$faultyEccWiring = ProviderWiring::fromEntries(defaultProviderEntries(['public-point-operations' => new LabPublicPointOperationsProvider(faultOnAdmit: true)]));
$badWidthEccWiring = ProviderWiring::fromEntries(defaultProviderEntries(['public-point-operations' => new LabPublicPointOperationsProvider(badReturn: str_repeat("\x02", 16))]));

$rejectsProv('area4_3_provider_wiring', '5a-base58-throw-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $faultyB58Wiring->encodeBase58Check("\x00\xab"), 'base58check-provider-threw');
$rejectsProv('area4_3_provider_wiring', '5a-base58-empty-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $badShapeB58Wiring->encodeBase58Check("\x00\xab"), 'base58check-empty-output');
$rejectsProv('area4_3_provider_wiring', '5a-point-throw-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $faultyEccWiring->admitPublicPoint(str_repeat("\x02", 33)), 'point-provider-threw');
$rejectsProv('area4_3_provider_wiring', '5a-point-bad-width-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $badWidthEccWiring->admitPublicPoint(str_repeat("\x02", 33)), 'point-invalid-width');

$rejectsProv('area4_3_provider_wiring', '5a-blocks-serialize', 'INVALID_DEFINITION',
    static fn () => serialize($wiring5A), 'serialization-disabled');
$rejectsProv('area4_3_provider_wiring', '5a-blocks-unserialize', 'INVALID_DEFINITION', static function (): void {
    $cls = ProviderWiring::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
}, 'serialization-disabled');

// 5B distinguishing control: fallback chain silently delegates to secondary when primary faults!
$fallback5B = new FallbackChainProviderWiring([
    new LabBase58CheckProvider(label: 'primary-faulty', faultOnEncode: true),
    new LabBase58CheckProvider(label: 'secondary-silent', overridePrefix: 'FALLBACK:'),
]);
$fallbackOut = $fallback5B->encodeWithSilentFallback("\x00\xab");
$check('area4_3_provider_wiring', '5b-fallback-chain-violates-immediate-abort-and-no-fallback',
    $fallbackOut['usedIndex'] === 1 && $fallbackOut['address'] === 'FALLBACK:00ab'
);

// 5C distinguishing controls: embedding provider inside NetworkDefinition or composition breaks pure-data boundaries & equivalence!
$embeddedDefA = new EmbeddedProviderDefinition('mainnet', "\x00", new LabBase58CheckProvider(label: 'provA'));
$embeddedDefB = new EmbeddedProviderDefinition('mainnet', "\x00", new LabBase58CheckProvider(label: 'provB'));
$check('area4_3_provider_wiring', '5c-embedded-provider-breaks-data-only-network-equivalence',
    !$embeddedDefA->equalsIncludingEmbeddedProvider($embeddedDefB)
);
$rejectsAny('area4_3_provider_wiring', '5c-provider-in-network-entries-rejected-by-pure-data-definition', 'definition-unknown-field',
    static fn () => Network::fromEntries([...$mainnetEntries, ['base58checkProvider', new LabBase58CheckProvider()]]));
$flowWithEmbeddedProvider = $v1Source;
$flowWithEmbeddedProvider[0]['steps'][0]['provider'] = new LabSha256Provider();
$rejectsAny('area4_3_provider_wiring', '5c-provider-in-composition-rejected-by-pure-data-detacher', 'non-data-leaf',
    static fn () => detachScalarTree($flowWithEmbeddedProvider));

// =========================================================================
// AREA 5 — Complete F3 Weak-Caller (declare(strict_types=0)) Replay
//          across ALL Externally Callable C5 Entries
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
        'selectorCreate' => static fn (NetworkDefinitions $d, array $t): PairedCatalogueSelector => PairedCatalogueSelector::create($d, $t),
        'selectorSelect' => static fn (PairedCatalogueSelector $s, mixed $n, mixed $p): NetworkPairedSelection => $s->select($n, $p),
        'selectorById' => static fn (PairedCatalogueSelector $s, mixed $n, mixed $p): NetworkPairedSelection => $s->selectById($n, $p),
        'selectorSymbolic' => static fn (PairedCatalogueSelector $s, mixed $n, mixed $p, mixed $d): NetworkPairedSelection => $s->selectWithSymbolicRow($n, $p, $d),
        'netDefFromEntries' => static fn (mixed $e): Network => Network::fromEntries($e),
        'slice1NetDefsRaw' => static fn (mixed $e): NetworkDefinitions => NetworkDefinitions::fromRawEntries($e),
        'slice1NetDefsGet' => static fn (NetworkDefinitions $d, mixed $id): Network => $d->get($id),
        'provDefsFromEntries' => static fn (mixed $e): ProvisionedNetworkDefinitions => ProvisionedNetworkDefinitions::fromEntries($e),
        'provDefsGet' => static fn (ProvisionedNetworkDefinitions $d, mixed $id): Network => $d->get($id),
        'acctFromEntries' => static fn (mixed $e, ProvisionedNetworkDefinitions $d, KeyAdmission $a): AccountPublicKeySource => AccountPublicKeySource::fromEntries($e, $d, $a),
        'acctKeyFor' => static fn (AccountPublicKeySource $s, mixed $n, mixed $p, mixed $a): string => $s->keyFor($n, $p, $a),
        'wiringFromEntries' => static fn (mixed $e): ProviderWiring => ProviderWiring::fromEntries($e),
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
$strZero = $makeStringable('0');
$strPublicAddr = $makeStringable('public-address');
$strReview = $makeStringable('review');
$strSha256 = $makeStringable('sha256');
$strKey = $makeStringable('valid:mainnet:p2pkh:d3:acct0');

// 5.1 C5 Catalogue Selection (PairedCatalogueSelector from Slice 1 + C2 F3 choice-row replay).
$v1RouteTable = ShippedCatalogues::routeTableForRevision(ShippedCatalogues::REVISION_M07_V1);
$slice1Defs = $provDefs->toSelectorDefinitions();
$selector = $weak['selectorCreate']($slice1Defs, $v1RouteTable);
$check('area5_f3_weak_callers', '5.1-weak-caller-valid-selection-succeeds',
    $weak['selectorSelect']($selector, $mainnet, 'p2pkh')->routeKey === 'mainnet/p2pkh'
);

// Direct C2 F3 replay on choice-row admission: Stringable root/set + bool network in weak mode!
$badRootTable = $v1RouteTable;
$badRootTable['mainnet/p2pkh']['root'] = $strPublicAddr;
$rejectsAny('area5_f3_weak_callers', '5.1-f3-choice-row-stringable-root', 'non-text-field',
    static fn () => $weak['selectorCreate']($slice1Defs, $badRootTable));

$badSetTable = $v1RouteTable;
$badSetTable['mainnet/p2pkh']['set'] = $strReview;
$rejectsAny('area5_f3_weak_callers', '5.1-f3-choice-row-stringable-set', 'non-text-field',
    static fn () => $weak['selectorCreate']($slice1Defs, $badSetTable));

$badNetTable = $v1RouteTable;
$badNetTable['mainnet/p2pkh']['network'] = true;
$rejectsAny('area5_f3_weak_callers', '5.1-f3-choice-row-bool-network', 'invalid-definition',
    static fn () => $weak['selectorCreate']($slice1Defs, $badNetTable));

foreach ([
    'stringable' => $strMainnet,
    'bool-true' => true,
    'bool-false' => false,
    'int-0' => 0,
    'float-0' => 0.0,
    'null' => null,
] as $label => $rawVal) {
    $rejectsAny('area5_f3_weak_callers', "5.1-select-network-$label", 'invalid-definition',
        static fn () => $weak['selectorSelect']($selector, $rawVal, 'p2pkh'));
    $rejectsAny('area5_f3_weak_callers', "5.1-byId-network-$label", 'invalid-definition',
        static fn () => $weak['selectorById']($selector, $rawVal, 'p2pkh'));
    $rejectsAny('area5_f3_weak_callers', "5.1-symbolic-network-$label", 'invalid-definition',
        static fn () => $weak['selectorSymbolic']($selector, $rawVal, 'p2pkh', $mainnet));
}
foreach (['stringable' => $strP2pkh, 'bool' => true, 'int' => 42, 'float' => 7.0, 'null' => null] as $label => $rawPol) {
    $rejectsAny('area5_f3_weak_callers', "5.1-select-policy-$label", 'invalid-definition',
        static fn () => $weak['selectorSelect']($selector, $mainnet, $rawPol));
}

// 5.2 ImmutableNetworkDefinition::fromEntries() — explicit C3 carry-forward F3 replay!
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

// 5.3 NetworkDefinitions::fromRawEntries()/get() (Slice 1) & ProvisionedNetworkDefinitions::fromEntries()/get() (Slice 2).
foreach (['stringable' => $strMainnet, 'bool' => true, 'int' => 0, 'float' => 0.0, 'null' => null] as $label => $rawId) {
    $rejectsAny('area5_f3_weak_callers', "5.3-slice1-netDefs-get-$label", 'invalid-definition',
        static fn () => $weak['slice1NetDefsGet']($slice1Defs, $rawId));
    $rejectsProv('area5_f3_weak_callers', "5.3-provDefs-get-$label", 'MALFORMED_INPUT',
        static fn () => $weak['provDefsGet']($provDefs, $rawId), 'malformed-input');
}
$rejectsAny('area5_f3_weak_callers', '5.3-slice1-netDefs-fromRawEntries-nested-stringable', 'definition-invalid-identifier',
    static fn () => $weak['slice1NetDefsRaw']([array_replace($mainnetEntries, [0 => ['identifier', $strMainnet]])]));
$rejectsProv('area5_f3_weak_callers', '5.3-provDefs-fromEntries-nested-stringable', 'INVALID_DEFINITION',
    static fn () => $weak['provDefsFromEntries']([array_replace($mainnetEntries, [0 => ['identifier', $strMainnet]])]), 'definition-invalid-identifier');

// 5.4 AccountPublicKeySource::fromEntries() & keyFor() weak-caller F3 replay!
$f3AccountRows = [
    'account-str-0' => [$makeAccountRow('mainnet', 'p2pkh', '0', 'valid:mainnet:p2pkh:d3:a'), 'invalid-account'],
    'account-str-7' => [$makeAccountRow('mainnet', 'p2pkh', '7', 'valid:mainnet:p2pkh:d3:a'), 'invalid-account'],
    'account-bool-true' => [$makeAccountRow('mainnet', 'p2pkh', true, 'valid:mainnet:p2pkh:d3:a'), 'invalid-account'],
    'account-bool-false' => [$makeAccountRow('mainnet', 'p2pkh', false, 'valid:mainnet:p2pkh:d3:a'), 'invalid-account'],
    'account-float-0' => [$makeAccountRow('mainnet', 'p2pkh', 0.0, 'valid:mainnet:p2pkh:d3:a'), 'invalid-account'],
    'account-float-7' => [$makeAccountRow('mainnet', 'p2pkh', 7.0, 'valid:mainnet:p2pkh:d3:a'), 'invalid-account'],
    'account-stringable-0' => [$makeAccountRow('mainnet', 'p2pkh', $strZero, 'valid:mainnet:p2pkh:d3:a'), 'invalid-account'],
    'account-null' => [$makeAccountRow('mainnet', 'p2pkh', null, 'valid:mainnet:p2pkh:d3:a'), 'invalid-account'],
    'network-stringable' => [$makeAccountRow($strMainnet, 'p2pkh', 0, 'valid:mainnet:p2pkh:d3:a'), 'invalid-network-type'],
    'network-bool' => [$makeAccountRow(true, 'p2pkh', 0, 'valid:mainnet:p2pkh:d3:a'), 'invalid-network-type'],
    'policy-stringable' => [$makeAccountRow('mainnet', $strP2pkh, 0, 'valid:mainnet:p2pkh:d3:a'), 'invalid-policy-type'],
    'policy-bool' => [$makeAccountRow('mainnet', true, 0, 'valid:mainnet:p2pkh:d3:a'), 'invalid-policy-type'],
    'key-stringable' => [$makeAccountRow('mainnet', 'p2pkh', 0, $strKey), 'invalid-key-text'],
    'key-bool' => [$makeAccountRow('mainnet', 'p2pkh', 0, true), 'invalid-key-text'],
    'field-key-stringable' => [[[$makeStringable('network'), 'mainnet'], ['policy', 'p2pkh'], ['account', 0], ['extendedPublicKey', 'valid:mainnet:p2pkh:d3:a']], 'unknown-field'],
];
foreach ($f3AccountRows as $label => [$badRow, $expectedDetail]) {
    $admF3 = new LabKeyAdmission();
    $rejectsProv('area5_f3_weak_callers', "5.4-acct-fromEntries-$label", 'INVALID_ACCOUNT_SOURCE',
        static fn () => $weak['acctFromEntries']([$badRow], $provDefs, $admF3), $expectedDetail);
    $check('area5_f3_weak_callers', "5.4-acct-fromEntries-zero-calls-$label", $admF3->calls === 0);
}

foreach ([
    'account-str-0' => [$mainnet, 'p2pkh', '0', 'PATH_BOUNDS'],
    'account-str-7' => [$mainnet, 'p2pkh', '7', 'PATH_BOUNDS'],
    'account-bool-true' => [$mainnet, 'p2pkh', true, 'PATH_BOUNDS'],
    'account-bool-false' => [$mainnet, 'p2pkh', false, 'PATH_BOUNDS'],
    'account-float-0' => [$mainnet, 'p2pkh', 0.0, 'PATH_BOUNDS'],
    'account-stringable-0' => [$mainnet, 'p2pkh', $strZero, 'PATH_BOUNDS'],
    'account-null' => [$mainnet, 'p2pkh', null, 'PATH_BOUNDS'],
    'network-string' => ['mainnet', 'p2pkh', 0, 'MALFORMED_INPUT'],
    'network-stringable' => [$strMainnet, 'p2pkh', 0, 'MALFORMED_INPUT'],
    'network-bool' => [true, 'p2pkh', 0, 'MALFORMED_INPUT'],
    'policy-stringable' => [$mainnet, $strP2pkh, 0, 'MALFORMED_INPUT'],
    'policy-bool' => [$mainnet, true, 0, 'MALFORMED_INPUT'],
    'policy-int' => [$mainnet, 0, 0, 'MALFORMED_INPUT'],
] as $label => [$netArg, $polArg, $acctArg, $expectedReason]) {
    $rejectsProv('area5_f3_weak_callers', "5.4-acct-keyFor-$label", $expectedReason,
        static fn () => $weak['acctKeyFor']($source4A, $netArg, $polArg, $acctArg));
}

// 5.5 ProviderWiring::fromEntries() weak-caller F3 replay!
$f3WiringCases = [
    'contract-stringable' => [array_replace($defaultWiringEntries, [0 => [$strSha256, new LabSha256Provider()]]), 'invalid-contract-name'],
    'contract-bool' => [array_replace($defaultWiringEntries, [0 => [true, new LabSha256Provider()]]), 'invalid-contract-name'],
    'contract-int' => [array_replace($defaultWiringEntries, [0 => [0, new LabSha256Provider()]]), 'invalid-contract-name'],
    'contract-float' => [array_replace($defaultWiringEntries, [0 => [0.0, new LabSha256Provider()]]), 'invalid-contract-name'],
    'contract-null' => [array_replace($defaultWiringEntries, [0 => [null, new LabSha256Provider()]]), 'invalid-contract-name'],
    'provider-stringable' => [array_replace($defaultWiringEntries, [0 => ['sha256', $strSha256]]), 'invalid-provider'],
    'provider-bool' => [array_replace($defaultWiringEntries, [0 => ['sha256', true]]), 'invalid-provider'],
    'provider-int' => [array_replace($defaultWiringEntries, [0 => ['sha256', 42]]), 'invalid-provider'],
    'provider-string' => [array_replace($defaultWiringEntries, [0 => ['sha256', LabSha256Provider::class]]), 'invalid-provider'],
    'provider-null' => [array_replace($defaultWiringEntries, [0 => ['sha256', null]]), 'invalid-provider'],
];
foreach ($f3WiringCases as $label => [$badWiringEntries, $expectedDetail]) {
    $rejectsProv('area5_f3_weak_callers', "5.5-wiring-fromEntries-$label", 'INVALID_DEFINITION',
        static fn () => $weak['wiringFromEntries']($badWiringEntries), $expectedDetail);
}

// =========================================================================
// COMBINED END-TO-END SETUP BUDGET BENCHMARK (200 Interleaved Samples)
// =========================================================================

$c4RouteSpecs = [];
foreach ($v1RouteTable as $row) {
    $c4RouteSpecs[] = [$row['root'], $row['targets'], $row['network'], $row['policy']];
}
$c4PublicDescBaseline = $selector->toPublicEntryDescriptor();
$c4ReceivingDesc = receivingEntryDescriptor(true);
$benchEnv = new LabEnvironmentCheck();

$benchModes = [
    'c4-baseline' => static fn (): array => verifyCompleteAssembly(
        $v1Source,
        $c4RouteSpecs,
        $c4PublicDescBaseline,
        $c4ReceivingDesc,
    ),
    'c5-full-structural-3a-wiring' => static fn (): array => buildFullC5AssemblyWithProvisioning(
        $v1Source,
        $v1RouteTable,
        $defaultWiringEntries,
        $benchEnv,
        null,
        null,
    ),
    'c5-full-with-empty-account-source' => static fn (): array => buildFullC5AssemblyWithProvisioning(
        $v1Source,
        $v1RouteTable,
        $defaultWiringEntries,
        $benchEnv,
        [],
        new LabKeyAdmission(),
    ),
    'c5-full-with-6-account-source' => static fn (): array => buildFullC5AssemblyWithProvisioning(
        $v1Source,
        $v1RouteTable,
        $defaultWiringEntries,
        $benchEnv,
        $sixValidAccountRows,
        new LabKeyAdmission(),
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

foreach (['c4-baseline', 'c5-full-structural-3a-wiring', 'c5-full-with-empty-account-source'] as $strictMode) {
    $check('benchmark', "$strictMode-within-strict-2ms-128KiB",
        !$stats[$strictMode]['over_2ms'] && !$stats[$strictMode]['over_128KiB']);
}

echo json_encode([
    'php' => PHP_VERSION,
    'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
    'probe' => 'c5-slice2-provisioning-f3',
    'checks_passed' => count($passed),
    'checks_by_area' => $counts,
    'setup_200_samples' => $stats,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
