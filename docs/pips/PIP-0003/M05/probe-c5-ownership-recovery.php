<?php
declare(strict_types=1);

namespace M05C5Lab;

use M05C2Lab\ProbeCapabilityNode;
use M05C2Lab\Rejected;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C3Lab\SemanticRejected;
use M05C4Entry\Runtime as C4Runtime;
use function M05C4Entry\verifyPublicEntryDescriptor;
use function M05C4Entry\verifyPublicRoutes;

ob_start();
require_once __DIR__ . '/probe-network-stability.php';
ob_end_clean();
require_once __DIR__ . '/c4-lab/prelude-receiving-checker.php';
require_once __DIR__ . '/c5-lab/ownership-recovery-models.php';

// Offline M05/C5 post-PIP00061 hardened verification probe (Areas 1, 2, 3 + O1-O5 + 200-sample budget benchmark).
// Runs standalone on PHP 8.3.36 / 8.4.27 with -d error_reporting=E_ALL -d display_errors=stderr -d opcache.enable_cli=0.

$counts = ['area1' => 0, 'area2' => 0, 'area3' => 0, 'benchmark' => 0];
$passed = [];

$check = static function (string $area, string $label, bool $ok) use (&$counts, &$passed): void {
    if (!$ok) {
        throw new \LogicException("[$area] Check failed: $label");
    }
    ++$counts[$area];
    $passed[] = "$area:$label";
};

$rejects = static function (string $area, string $label, string $expectedReason, callable $fn, ?string $expectedDetail = null) use ($check): void {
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
    throw new \LogicException("[$area] $label unexpectedly succeeded (expected reason '$expectedReason')");
};

$domainFails = static function (string $area, string $label, string $expectedCode, callable $fn) use ($check): void {
    try {
        $fn();
    } catch (\DomainException $e) {
        if ($e->getMessage() !== $expectedCode) {
            throw new \LogicException("[$area] $label expected DomainException '$expectedCode', got '{$e->getMessage()}'");
        }
        $check($area, $label, true);
        return;
    }
    throw new \LogicException("[$area] $label unexpectedly succeeded (expected DomainException '$expectedCode')");
};

$shippedDefs = NetworkDefinitions::shipped();
$mainnet = $shippedDefs->get('mainnet');
$testnet = $shippedDefs->get('testnet');
$signet = Network::fromEntries(QualificationCatalogue::signetEntries());
$syntheticNet = Network::fromEntries(QualificationCatalogue::syntheticNetworkEntries());

$v1Source = ShippedCatalogues::sourceForRevision(ShippedCatalogues::REVISION_M07_V1);
$v1BindingRows = ShippedCatalogues::bindingRowsForRevision(ShippedCatalogues::REVISION_M07_V1);
$m06Source = ShippedCatalogues::sourceForRevision(ShippedCatalogues::REVISION_M06_P2PKH_V1);
$m06BindingRows = ShippedCatalogues::bindingRowsForRevision(ShippedCatalogues::REVISION_M06_P2PKH_V1);

$wiringM07 = ProviderWiring::forM07(defaultProviderEntries());
$wiringM06 = ProviderWiring::forM06P2pkh(defaultM06ProviderEntries());

// =========================================================================
// AREA 1 — Closed Shipped Catalogue, Single Shipped Revision, Qualification
//          Boundary, Two-Tier Test Doubles & C1 Fitness (1A vs 1B/1C/1D)
// =========================================================================

// 1.0 CP-1 closure: zero public fromVerified(array) bypass anywhere on ShippedAssembly or QualificationAssembly.
$check('area1', '1a-cp1-zero-public-fromVerified-bypass',
    !method_exists(ShippedAssembly::class, 'fromVerified')
    && !method_exists(QualificationAssembly::class, 'fromVerified')
    && !class_exists(ShippedAssemblyFactory::class, false)
);

// 1.1 Ordinary case: all 6 shipped (network, policy) pairs pass validation and execution
// identically across 1A (ShippedAssembly::buildShipped), untouched 1B (MutablePublicRegistry),
// 1C (HardcodedClosedAssembly), and 1D (PublicConsumerCatalogueAssembly).
$assemblyV1 = ShippedAssembly::buildShipped($wiringM07);
$hardcoded1C = HardcodedClosedAssembly::create($wiringM07);
$registry1B = new MutablePublicRegistry();
$live1B = $registry1B->buildLiveAssembly();
$consumer1DOrdinary = PublicConsumerCatalogueAssembly::fromConsumerCatalogue(
    $v1Source,
    $shippedDefs,
    $v1BindingRows,
    ShippedCatalogues::M07_POLICIES,
    'public-address',
    true,
    true,
    $wiringM07,
);

$v1Inspect = $assemblyV1->inspect();
$totalV1Nodes = array_sum(array_map(static fn (array $r): int => count($r['nodes']), $v1Inspect['routes']));
$check('area1', '1a-shipped-v1-metadata-and-46-c4-nodes',
    $assemblyV1->revisionId === ShippedCatalogues::REVISION_M07_V1
    && $assemblyV1->boundaryKind === 'shipped'
    && count($assemblyV1->supportedRoutes) === 6
    && $totalV1Nodes === 46
    && strlen($assemblyV1->catalogueDigest) === 64
    && count($v1Inspect['providerContracts']) === 6
    && $v1Inspect['capabilityDoubles'] === []
);

$expectedTerminals = [
    'p2pkh' => 'p2pkh-address',
    'p2sh-p2wpkh' => 'nested-witness-address',
    'p2wpkh' => 'native-witness-address',
];
$v1Outputs = [];
foreach (['mainnet' => $mainnet, 'testnet' => $testnet] as $netId => $netDef) {
    foreach ($expectedTerminals as $policy => $terminal) {
        $log = new AuditExecutionLog();
        $res1A = $assemblyV1->derivePublic($netDef, $policy, 'fixture-key', [0, 7], $log);
        $res1C = $hardcoded1C->derivePublic($netDef, $policy, 'fixture-key', [0, 7]);
        $res1D = $consumer1DOrdinary->derivePublic($netDef, $policy, 'fixture-key', [0, 7]);
        $term1B = $live1B->resolveTerminal($netId, $policy);
        $v1Outputs["$netId/$policy"] = $res1A;

        $check('area1', "ordinary-parity-$netId-$policy",
            $res1A === $res1C
            && $res1A === $res1D
            && $res1A['network'] === $netId
            && $res1A['policy'] === $policy
            && $res1A['relativePath'] === [0, 7]
            && $term1B === $terminal
            && $log->boundNetworks === [$netId]
            && $log->doubleCalls === []
        );
    }
}

// 1.1b O5 / CP-5.2: M06 clean 3-flow catalogue + 5-contract ProviderWiring + full 6-version O02 map retained!
$assemblyM06 = ShippedAssembly::buildM06P2pkh($wiringM06);
$m06FlowIds = array_column($m06Source, 'id');
$check('area1', '1a-o5-m06-clean-3-flows-5-contracts-distinct-digest',
    $assemblyM06->revisionId === ShippedCatalogues::REVISION_M06_P2PKH_V1
    && $m06FlowIds === ['hash160', 'public-address', 'p2pkh-address']
    && !in_array('nested-witness-address', $m06FlowIds, true)
    && !in_array('native-witness-address', $m06FlowIds, true)
    && $assemblyM06->catalogueDigest !== $assemblyV1->catalogueDigest
    && $assemblyM06->supportedRoutes === ['mainnet/p2pkh', 'testnet/p2pkh']
    && count($assemblyM06->inspect()['providerContracts']) === 5
    && !in_array('segwit-v0-keyhash-encoder', $assemblyM06->inspect()['providerContracts'], true)
    && $assemblyM06->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]) === $v1Outputs['mainnet/p2pkh']
    && $assemblyM06->derivePublic($testnet, 'p2pkh', 'fixture-key', [0, 7]) === $v1Outputs['testnet/p2pkh']
);

// Verify M02 O02 full 6-version map stays intact in M06 NetworkDefinitions (ypub/zpub -> INCOMPATIBLE_INTENT, not UNSUPPORTED_VERSION).
$m06Mainnet = $assemblyM06->selectionForRoute('mainnet/p2pkh')->network;
$m06Testnet = $assemblyM06->selectionForRoute('testnet/p2pkh')->network;
$check('area1', '1a-o5-m06-retains-full-6-version-o02-map',
    count($m06Mainnet->publicVersions()) === 3
    && count($m06Testnet->publicVersions()) === 3
    && $m06Mainnet->policyForVersion('0488b21e') === 'p2pkh'
    && $m06Mainnet->policyForVersion('049d7cb2') === 'p2sh-p2wpkh'
    && $m06Mainnet->policyForVersion('04b24746') === 'p2wpkh'
    && $m06Testnet->policyForVersion('043587cf') === 'p2pkh'
    && $m06Testnet->policyForVersion('044a5262') === 'p2sh-p2wpkh'
    && $m06Testnet->policyForVersion('045f1cf6') === 'p2wpkh'
);

// M06 vs M07 contract-set mismatch rejected atomically at setup!
$rejects('area1', '1a-m07-rejects-5-contract-m06-wiring', 'INVALID_DEFINITION',
    static fn () => ShippedAssembly::buildShipped($wiringM06), 'missing-contract');
$rejects('area1', '1a-m06-rejects-6-contract-m07-wiring', 'INVALID_DEFINITION',
    static fn () => ShippedAssembly::buildM06P2pkh($wiringM07), 'unexpected-contract');

foreach (['p2sh-p2wpkh', 'p2wpkh'] as $excludedPolicy) {
    $domainFails('area1', "1a-m06-rejects-$excludedPolicy", 'UNSUPPORTED_INTENT',
        static fn () => $assemblyM06->derivePublic($mainnet, $excludedPolicy, 'fixture-key', [0, 7]));
    $rejects('area1', "1a-m06-select-rejects-$excludedPolicy", 'UNSUPPORTED_INTENT',
        static fn () => $assemblyM06->select($mainnet, $excludedPolicy), 'unsupported-intent');
}

// 1.2 Distinguishing control (a): Shipped boundary rejects signet, v2 string lookup, external files/JSON/YAML, and caller flows.
foreach ([
    'signet-revision' => 'signet',
    'non-shipped-v2-revision' => 'bitcoin-m07-v2',
    'file-uri-revision' => 'file:///etc/paycrypto/catalogue.json',
    'json-payload-revision' => '{"id":"custom"}',
    'yaml-path-revision' => 'catalogue.yaml',
] as $label => $badRevision) {
    $rejects('area1', "1a-shipped-catalogue-rejects-$label", 'unknown-shipped-revision',
        static fn () => ShippedCatalogues::sourceForRevision($badRevision));
}
foreach ([
    'json-string' => '{"flows":[]}',
    'yaml-string' => "flows:\n  - id: custom\n",
    'file-path' => '/tmp/external-catalogue.php',
    'caller-array' => $v1Source,
] as $label => $externalInput) {
    $rejects('area1', "1a-shipped-rejects-external-$label", 'external-loader-disallowed',
        static fn () => ShippedAssembly::rejectExternalCatalogue($externalInput));
}
$domainFails('area1', '1a-shipped-derive-rejects-signet', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->derivePublic($signet, 'p2pkh', 'fixture-key', [0, 7]));
$rejects('area1', '1a-shipped-select-rejects-signet', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->select($signet, 'p2pkh'), 'unsupported-intent');

// 1.3 Distinguishing control (b): Immutable revision rebuild isolation (v1 shipped vs v2 via qualification boundary).
$v1InspectBeforeV2 = $assemblyV1->inspect();
$v1DigestBeforeV2 = $assemblyV1->catalogueDigest;
$assemblyV2 = QualificationAssembly::build(QualificationCatalogue::withM07V2Profile(), $wiringM07);
$v2Inspect = $assemblyV2->inspect();

$v1KeyhashPaths = array_map(static fn (array $n): array => $n['at'], $v1Inspect['routes']['mainnet/p2pkh']['nodes']);
$v2KeyhashPaths = array_map(static fn (array $n): array => $n['at'], $v2Inspect['routes']['mainnet/p2pkh']['nodes']);

$check('area1', '1a-v2-qualification-rebuild-distinct-digest-leaves-v1-intact',
    $assemblyV1->revisionId === ShippedCatalogues::REVISION_M07_V1
    && $assemblyV2->revisionId === null
    && $assemblyV2->boundaryKind === 'qualification-audit'
    && $assemblyV1->catalogueDigest === $v1DigestBeforeV2
    && $assemblyV1->catalogueDigest !== $assemblyV2->catalogueDigest
    && $assemblyV1->inspect() === $v1InspectBeforeV2
    && in_array(['keyhash', 'sha'], $v1KeyhashPaths, true)
    && in_array(['keyhash', 'shaStep'], $v2KeyhashPaths, true)
    && !in_array(['keyhash', 'shaStep'], $v1KeyhashPaths, true)
);
foreach (['mainnet' => $mainnet, 'testnet' => $testnet] as $netId => $netDef) {
    foreach (['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'] as $policy) {
        $check('area1', "1a-v1-vs-v2-output-parity-$netId-$policy",
            $assemblyV1->derivePublic($netDef, $policy, 'fixture-key', [0, 7]) === $v1Outputs["$netId/$policy"]
            && $assemblyV2->derivePublic($netDef, $policy, 'fixture-key', [0, 7]) === $v1Outputs["$netId/$policy"]
        );
    }
}

// 1.4 Distinguishing control (c): Two-tier test-double substitution + Signet qualification through EXACT SAME validator.
// Tier 1: Production ShippedAssembly plugs ONLY delegated contracts via ProviderWiring (5A).
$tier1Wiring = ProviderWiring::forM07(defaultProviderEntries([
    'base58check' => new LabBase58CheckProvider(label: 'tier1-b58', overridePrefix: 'TIER1-B58:'),
]));
$tier1Shipped = ShippedAssembly::buildShipped($tier1Wiring);
$tier1Res = $tier1Shipped->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]);
$check('area1', '1a-tier1-shipped-delegated-provider-substitution',
    $tier1Shipped->catalogueDigest === $assemblyV1->catalogueDigest
    && str_starts_with($tier1Res['address'], 'TIER1-B58:00')
    && str_starts_with($assemblyV1->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7])['address'], 'b58:00')
);

$faultyTier1Wiring = ProviderWiring::forM07(defaultProviderEntries([
    'base58check' => new LabBase58CheckProvider(faultOnEncode: true),
]));
$faultyTier1Shipped = ShippedAssembly::buildShipped($faultyTier1Wiring);
$domainFails('area1', '1a-tier1-shipped-provider-fault-aborts-with-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $faultyTier1Shipped->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]));

// Qualification Signet profile.
$signetCat = QualificationCatalogue::withSignetProfile();
$signetAssembly = QualificationAssembly::build($signetCat, $wiringM07);
$check('area1', '1a-qualification-signet-boundary-metadata',
    $signetAssembly->boundaryKind === 'qualification-audit'
    && $signetAssembly->revisionId === null
    && count($signetAssembly->supportedRoutes) === 9
    && $signetAssembly->catalogueDigest === $assemblyV1->catalogueDigest
);

foreach (['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'] as $policy) {
    $sigLog = new AuditExecutionLog();
    $sigRes = $signetAssembly->derivePublic($signet, $policy, 'fixture-key', [0, 7], $sigLog);
    $testRes = $signetAssembly->derivePublic($testnet, $policy, 'fixture-key', [0, 7]);
    $check('area1', "1a-qualification-signet-reuses-testnet-encoding-$policy",
        $sigRes['network'] === 'signet'
        && $testRes['network'] === 'testnet'
        && $sigRes['address'] === $testRes['address']
        && $sigLog->boundNetworks === ['signet']
    );
}

// Invalid wiring mutation on Signet MUST still be rejected by C3/C4 BoundedLineageChecker!
$badSignetRoleSwap = ShippedCatalogues::c4BitcoinDeclarationsV1();
$badSignetRoleSwap[2]['steps'][0]['parameters'][0]['version']['field'] = 'p2shVersion';
$rejects('area1', '1a-qualification-signet-rejects-role-swap-mutation', 'parameter-role-mismatch',
    static fn () => QualificationAssembly::build(QualificationCatalogue::withSignetProfile($badSignetRoleSwap), $wiringM07));

$badSignetDropSha = ShippedCatalogues::c4BitcoinDeclarationsV1();
$badSignetDropSha[0]['steps'] = [[
    'id' => 'ripe',
    'capability' => 'ripemd160',
    'inputs' => [['bytes' => ['input' => 'bytes']]],
    'parameters' => [],
]];
$rejects('area1', '1a-qualification-signet-rejects-broken-hash160-lineage', 'invalid-hash160-lineage',
    static fn () => QualificationAssembly::build(QualificationCatalogue::withSignetProfile($badSignetDropSha), $wiringM07));

// Tier 2: QualificationAssembly additionally substitutes contract-typed CapabilityDouble on OWNED
// (p2pkh-payload) as well as delegated boundaries through the EXACT SAME verified executor!
$ownedPayloadCalls = 0;
$ownedPayloadDouble = new CapabilityDouble(
    'p2pkh-payload',
    'auditor-owned-p2pkh-payload-double',
    static function (array $ctx) use (&$ownedPayloadCalls): string {
        ++$ownedPayloadCalls;
        return "\xaa" . str_repeat("\x11", 20);
    }
);
$b58Calls = 0;
$b58Double = new CapabilityDouble(
    'base58check-encode',
    'auditor-base58-double',
    static function (array $ctx) use (&$b58Calls): string {
        ++$b58Calls;
        return 'DOUBLE-B58[' . $ctx['network'] . ':' . $ctx['policy'] . ':' . bin2hex((string) $ctx['state']['payload']) . ']';
    }
);
$bech32Double = new CapabilityDouble(
    'segwit-v0-keyhash-encode',
    'auditor-segwit-double',
    static fn (array $ctx): string => 'DOUBLE-BECH32[' . $ctx['network'] . ':' . (string) $ctx['projectedParam'] . ':' . bin2hex((string) $ctx['state']['keyHash']) . ']'
);
$doubleAssembly = QualificationAssembly::build($signetCat, $wiringM07, [$ownedPayloadDouble, $b58Double, $bech32Double]);

$doubleLog1 = new AuditExecutionLog();
$doubleResP2pkh = $doubleAssembly->derivePublic($signet, 'p2pkh', 'fixture-key', [0, 7], $doubleLog1);
$doubleLog2 = new AuditExecutionLog();
$doubleResP2wpkh = $doubleAssembly->derivePublic($mainnet, 'p2wpkh', 'fixture-key', [0, 7], $doubleLog2);
$check('area1', '1a-tier2-qualification-owned-and-delegated-doubles-execute-through-verified-plan',
    $ownedPayloadCalls === 1
    && $b58Calls === 1
    && str_starts_with($doubleResP2pkh['address'], 'DOUBLE-B58[signet:p2pkh:aa1111')
    && $doubleLog1->doubleCalls === [
        ['capability' => 'p2pkh-payload', 'label' => 'auditor-owned-p2pkh-payload-double', 'at' => ['encode', 'payload']],
        ['capability' => 'base58check-encode', 'label' => 'auditor-base58-double', 'at' => ['encode', 'encode']],
    ]
    && str_starts_with($doubleResP2wpkh['address'], 'DOUBLE-BECH32[mainnet:bc:')
    && $doubleLog2->doubleCalls === [
        ['capability' => 'segwit-v0-keyhash-encode', 'label' => 'auditor-segwit-double', 'at' => ['encode', 'encode']],
    ]
    && $doubleAssembly->inspect()['capabilityDoubles'] === [
        'p2pkh-payload' => 'auditor-owned-p2pkh-payload-double',
        'base58check-encode' => 'auditor-base58-double',
        'segwit-v0-keyhash-encode' => 'auditor-segwit-double',
    ]
);

// Bad test doubles: unknown capability, removed receiving capability, duplicate double, invalid shape,
// runtime contract breach, and broken wiring (0 double calls!).
$rejects('area1', '1a-qualification-rejects-unknown-capability-double', 'unknown-capability-double',
    static fn () => new CapabilityDouble('arbitrary-uncontracted-op', 'bad', static fn (): string => 'x'));
$rejects('area1', '1a-qualification-rejects-removed-pip00010-receiving-capability', 'unknown-capability-double',
    static fn () => new CapabilityDouble('account-key-selection', 'removed', static fn (): string => 'x'));
$rejects('area1', '1a-qualification-rejects-duplicate-capability-double', 'duplicate-capability-double',
    static fn () => QualificationAssembly::build($signetCat, $wiringM07, [$b58Double, $b58Double]));
$rejects('area1', '1a-qualification-rejects-non-double-entry', 'invalid-capability-double',
    static fn () => QualificationAssembly::build($signetCat, $wiringM07, ['not-a-double']));

$brokenReturnDouble = new CapabilityDouble('base58check-encode', 'empty-return-double', static fn (): string => '');
$brokenDoubleAssembly = QualificationAssembly::build($signetCat, $wiringM07, [$brokenReturnDouble]);
$domainFails('area1', '1a-qualification-bad-double-return-normalized-to-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $brokenDoubleAssembly->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]));

$uninvokedCount = 0;
$neverInvokedDouble = new CapabilityDouble('base58check-encode', 'never-invoked', static function () use (&$uninvokedCount): string {
    ++$uninvokedCount;
    return 'should-not-run';
});
$rejects('area1', '1a-qualification-bad-wiring-with-valid-double-aborts-before-invocation', 'parameter-role-mismatch',
    static fn () => QualificationAssembly::build(QualificationCatalogue::withSignetProfile($badSignetRoleSwap), $wiringM07, [$neverInvokedDouble]));
$check('area1', '1a-qualification-double-zero-invocations-on-setup-rejection', $uninvokedCount === 0);

// F3 regression: Tier-2 doubles on witness-v0-keyhash-script, ckd-public-path, and non-domain exception containment!
$scriptDouble = new CapabilityDouble(
    'witness-v0-keyhash-script',
    'auditor-witness-script-double',
    static fn (array $ctx): string => "\x00\x14" . str_repeat("\x5a", 20)
);
$scriptDoubleAsm = QualificationAssembly::build($signetCat, $wiringM07, [$scriptDouble]);
$scriptDoubleAddr = $scriptDoubleAsm->derivePublic($mainnet, 'p2sh-p2wpkh', 'fixture-key', [0, 7])['address'];
$check('area1', '1a-f3-witness-script-double-produces-full-p2sh-address',
    strlen($scriptDoubleAddr) === 46
    && str_starts_with($scriptDoubleAddr, 'b58:05')
    && $scriptDoubleAddr !== 'b58:05'
    && $scriptDoubleAddr !== $v1Outputs['mainnet/p2sh-p2wpkh']['address']
);

$ckdDouble = new CapabilityDouble(
    'ckd-public-path',
    'auditor-ckd-double',
    static fn (array $ctx): string => 'ckd-custom:' . $ctx['key'] . ':' . implode('/', $ctx['path'])
);
$ckdDoubleAsm = QualificationAssembly::build($signetCat, $wiringM07, [$ckdDouble]);
$ckdAddr1 = $ckdDoubleAsm->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7])['address'];
$ckdAddr2 = $ckdDoubleAsm->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 8])['address'];
$ckdAddr3 = $ckdDoubleAsm->derivePublic($mainnet, 'p2pkh', 'other-key', [0, 7])['address'];
$check('area1', '1a-f3-ckd-double-differentiates-distinct-keys-and-paths',
    $ckdAddr1 !== $ckdAddr2
    && $ckdAddr1 !== $ckdAddr3
    && $ckdAddr2 !== $ckdAddr3
    && $ckdAddr1 !== $v1Outputs['mainnet/p2pkh']['address']
);

$throwingDouble = new CapabilityDouble(
    'base58check-encode',
    'throwing-runtime-double',
    static function (): string {
        throw new \RuntimeException('vendor-double-boom');
    }
);
$throwingDoubleAsm = QualificationAssembly::build($signetCat, $wiringM07, [$throwingDouble]);
$domainFails('area1', '1a-f3-tier2-runtime-exception-normalized-to-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $throwingDoubleAsm->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]));

// N5 regression: Tier-2 DomainException allowlist — documented FailureReason propagates, undocumented secret normalizes to PROVIDER_FAILURE!
$docDomainDouble = new CapabilityDouble(
    'ckd-public-path',
    'documented-invalid-child-double',
    static function (): string {
        throw new \DomainException('INVALID_CHILD');
    }
);
$docDomainAsm = QualificationAssembly::build($signetCat, $wiringM07, [$docDomainDouble]);
$domainFails('area1', '1a-n5-documented-domain-exception-propagates', 'INVALID_CHILD',
    static fn () => $docDomainAsm->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]));

$secretDomainDouble = new CapabilityDouble(
    'base58check-encode',
    'undocumented-secret-domain-double',
    static function (): string {
        throw new \DomainException('undocumented-vendor-secret');
    }
);
$secretDomainAsm = QualificationAssembly::build($signetCat, $wiringM07, [$secretDomainDouble]);
$domainFails('area1', '1a-n5-undocumented-domain-exception-normalized-to-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $secretDomainAsm->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]));

// F5 regression: setup-time delegated-capability coverage check in QualificationAssembly::build()!
$p2wpkhOnlyRows = [[
    'network' => 'mainnet',
    'policy' => 'p2wpkh',
    'set' => 'p2wpkh_m06_uncovered',
    'root' => 'public-address',
    'targets' => [['at' => ['encode'], 'composition' => 'native-witness-address']],
]];
$p2wpkhM06Cat = QualificationCatalogue::fromInMemory(
    'p2wpkh-with-m06-wiring',
    $v1Source,
    $shippedDefs,
    $p2wpkhOnlyRows,
    ShippedCatalogues::M07_POLICIES,
    'public-address',
    true,
    true,
    REQUIRED_M06_P2PKH_CONTRACTS,
);
$uncoveredCapture = new AuditSourceCapture();
$rejects('area1', '1a-f5-p2wpkh-with-m06-5-contract-wiring-rejected-at-setup', 'INVALID_DEFINITION',
    static fn () => QualificationAssembly::build($p2wpkhM06Cat, $wiringM06, [], $uncoveredCapture), 'missing-contract');
$check('area1', '1a-f5-uncovered-setup-rejection-does-not-pollute-capture',
    !$uncoveredCapture->hasDigest($assemblyV1->catalogueDigest)
);
$coveredByDoubleAsm = QualificationAssembly::build($p2wpkhM06Cat, $wiringM06, [$bech32Double]);
$check('area1', '1a-f5-tier2-double-covers-missing-delegated-contract-at-setup',
    str_starts_with($coveredByDoubleAsm->derivePublic($mainnet, 'p2wpkh', 'fixture-key', [0, 7])['address'], 'DOUBLE-BECH32[mainnet:bc:')
);

// 1.4b C1 independent-flow fitness control: synthetic non-Bitcoin independent root/policy passes through
// the EXACT SAME internal C2 + C3 + 3A engine in QualificationCatalogue while ShippedAssembly rejects it!
$c1SyntheticCat = QualificationCatalogue::withSyntheticIndependentFlowProfile();
$c1Capture = new AuditSourceCapture();
$c1SyntheticAssembly = QualificationAssembly::build($c1SyntheticCat, $wiringM06, [], $c1Capture);
$c1ExecLog = new AuditExecutionLog();
$c1ExecOut = $c1SyntheticAssembly->executeSyntheticRoute($syntheticNet, 'synthetic-two-results', 'addr-c1-fit', $c1ExecLog);
$c1Rec = $c1SyntheticAssembly->admittedPlanRecord('synthetic/synthetic-two-results');
$c1Recovered = SourceRecovery::recoverFromCapture($c1Rec, $c1Capture);

$check('area1', '1a-c1-independent-flow-fitness-passes-same-internal-engine',
    $c1SyntheticAssembly->supportedRoutes === ['synthetic/synthetic-two-results']
    && $c1ExecOut['network'] === 'synthetic'
    && $c1ExecOut['policy'] === 'synthetic-two-results'
    && $c1ExecOut['outputs'] === [
        'first' => 'make-result(addr-c1-fit)',
        'second' => 'second-result-fixture(addr-c1-fit)',
    ]
    && $c1ExecLog->trace === ['make-result', 'second-result-fixture']
    && $c1Rec->provenance->compositionAt(['left', 'end']) === 'result-a'
    && $c1Rec->provenance->compositionAt(['right', 'end']) === 'result-b'
    && $c1Recovered->catalogueDigest === $c1SyntheticAssembly->catalogueDigest
    && $c1Recovered->replayedNodeCount === 2
);
$domainFails('area1', '1a-shipped-rejects-c1-synthetic-network', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->derivePublic($syntheticNet, 'synthetic-two-results', 'fixture-key', [0, 7]));
$domainFails('area1', '1a-shipped-rejects-c1-synthetic-policy-on-mainnet', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->derivePublic($mainnet, 'synthetic-two-results', 'fixture-key', [0, 7]));

// F6 regression: executeSyntheticRoute() double empty-return and non-domain throw normalize to PROVIDER_FAILURE.
$synthEmptyDouble = new CapabilityDouble('make-result', 'synth-empty', static fn (): string => '');
$synthEmptyAsm = QualificationAssembly::build($c1SyntheticCat, $wiringM06, [$synthEmptyDouble]);
$domainFails('area1', '1a-f6-synthetic-empty-double-return-normalized-to-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $synthEmptyAsm->executeSyntheticRoute($syntheticNet, 'synthetic-two-results', 'addr'));

$synthThrowDouble = new CapabilityDouble('make-result', 'synth-throw', static function (): string {
    throw new \RuntimeException('synthetic-double-crash');
});
$synthThrowAsm = QualificationAssembly::build($c1SyntheticCat, $wiringM06, [$synthThrowDouble]);
$domainFails('area1', '1a-f6-synthetic-throw-double-normalized-to-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $synthThrowAsm->executeSyntheticRoute($syntheticNet, 'synthetic-two-results', 'addr'));

// N5 + N6 regressions on executeSyntheticRoute(): undocumented DomainException normalizes to PROVIDER_FAILURE,
// and selection failures use the same \DomainException channel as derivePublic()!
$synthSecretDomainDouble = new CapabilityDouble('make-result', 'synth-secret-domain', static function (): string {
    throw new \DomainException('undocumented-vendor-secret');
});
$synthSecretDomainAsm = QualificationAssembly::build($c1SyntheticCat, $wiringM06, [$synthSecretDomainDouble]);
$domainFails('area1', '1a-n5-synthetic-undocumented-domain-exception-normalized-to-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $synthSecretDomainAsm->executeSyntheticRoute($syntheticNet, 'synthetic-two-results', 'addr'));

$domainFails('area1', '1a-n6-synthetic-unknown-policy-throws-domain-exception-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $c1SyntheticAssembly->executeSyntheticRoute($syntheticNet, 'unknown-synthetic-policy', 'addr'));

// N3 + N4 regressions: validate & detach $allowedPolicies and $requiredContracts in QualificationCatalogue::fromInMemory()
// and guard ProviderWiring::assertExactContracts() against non-string/non-existent interface names (zero \Error escape).
$rejects('area1', '1a-n3-qualCat-rejects-int-required-contract-interface', 'INVALID_DEFINITION',
    static fn () => QualificationCatalogue::fromInMemory('bad-req-int', $v1Source, $shippedDefs, $v1BindingRows, null, 'public-address', true, true, ['sha256' => 123]),
    'invalid-required-contract');
$rejects('area1', '1a-n3-qualCat-rejects-nonexistent-required-contract-interface', 'INVALID_DEFINITION',
    static fn () => QualificationCatalogue::fromInMemory('bad-req-missing', $v1Source, $shippedDefs, $v1BindingRows, null, 'public-address', true, true, ['sha256' => 'NonExistent\\Iface']),
    'invalid-required-contract');
$rejects('area1', '1a-n3-wiring-assertExactContracts-rejects-int-interface', 'INVALID_DEFINITION',
    static fn () => $wiringM07->assertExactContracts(['sha256' => 123]),
    'invalid-required-contract');
$rejects('area1', '1a-n3-wiring-assertExactContracts-rejects-nonexistent-interface', 'INVALID_DEFINITION',
    static fn () => $wiringM07->assertExactContracts(['sha256' => 'NonExistent\\Iface']),
    'invalid-required-contract');
$rejects('area1', '1a-n3-qualCat-rejects-non-bool-allowed-policy', 'INVALID_DEFINITION',
    static fn () => QualificationCatalogue::fromInMemory('bad-pol-int', $v1Source, $shippedDefs, $v1BindingRows, ['p2pkh' => 1]),
    'invalid-policy-allowlist');

$aliasedPolFlag = true;
$aliasedPolMap = ['p2pkh' => &$aliasedPolFlag];
$aliasedReqIface = Sha256Provider::class;
$aliasedReqMap = ['sha256' => &$aliasedReqIface];
$n4DetachedCat = QualificationCatalogue::fromInMemory(
    'n4-alias-detach',
    $v1Source,
    $shippedDefs,
    [$v1BindingRows[0]],
    $aliasedPolMap,
    'public-address',
    true,
    true,
    $aliasedReqMap,
);
$aliasedPolFlag = false;
$aliasedReqIface = 'Mutated';
$check('area1', '1a-n4-qualCat-detaches-allowedPolicies-and-requiredContracts-aliases',
    $n4DetachedCat->allowedPolicies['p2pkh'] === true
    && $n4DetachedCat->requiredContracts['sha256'] === Sha256Provider::class
);

// 1.5 Distinguishing control (d): Mutating caller-held arrays, PHP reference aliases, and inspection views has zero effect.
$aliasedStepId = 'sha';
$aliasedTerminal = 'p2pkh-address';
$callerSource = ShippedCatalogues::c4BitcoinDeclarationsV1();
$callerSource[0]['steps'][0]['id'] =& $aliasedStepId;
$callerRows = [[
    'network' => 'mainnet',
    'policy' => 'p2pkh',
    'set' => 'caller_detached',
    'root' => 'public-address',
    'targets' => [['at' => ['encode'], 'composition' => &$aliasedTerminal]],
]];
$callerCat = QualificationCatalogue::fromInMemory('caller-alias-test', $callerSource, $shippedDefs, $callerRows);
$callerAssembly = QualificationAssembly::build($callerCat, $wiringM07);
$callerDigestBefore = $callerAssembly->catalogueDigest;
$callerResultBefore = $callerAssembly->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]);

$aliasedStepId = 'tamperedStep';
$aliasedTerminal = 'native-witness-address';
$callerSource[0]['id'] = 'hacked';
$callerRows[0]['root'] = 'hacked';
$inspectCopy = $callerAssembly->inspect();
$inspectCopy['supportedRoutes'][0] = 'tampered/route';
$inspectCopy['routes']['mainnet/p2pkh']['nodes'][0]['capability'] = 'tampered-cap';

$check('area1', '1a-caller-array-alias-and-inspect-mutations-have-zero-effect',
    $callerAssembly->catalogueDigest === $callerDigestBefore
    && $callerAssembly->supportedRoutes === ['mainnet/p2pkh']
    && $callerAssembly->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]) === $callerResultBefore
    && $callerAssembly->inspect()['routes']['mainnet/p2pkh']['nodes'][0]['capability'] === 'extended-public-key-admission'
);

$rejects('area1', '1a-shipped-assembly-blocks-unserialize', 'serialization-disabled', static function (): void {
    $cls = ShippedAssembly::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
});
$rejects('area1', '1a-qualification-assembly-blocks-unserialize', 'serialization-disabled', static function (): void {
    $cls = QualificationAssembly::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
});
$check('area1', '1a-shipped-assembly-blocks-readonly-write', (static function () use ($assemblyV1): bool {
    try {
        $assemblyV1->revisionId = 'tampered';
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'readonly property');
    }
    return false;
})());

// 1.6 Candidate 1B (MutablePublicRegistry) concrete counterexamples: O02 violation & post-build mutation.
$registry1B->registerNetwork($signet);
$registry1B->registerRoute('signet', 'p2pkh', 'p2pkh-address');
$registry1B->registerRoute('mainnet', 'p2tr-unreviewed', 'unreviewed-taproot-terminal');
$registry1B->registerRoute('mainnet', 'p2pkh', 'native-witness-address'); // silent override!
$check('area1', '1b-mutable-registry-violates-o02-and-mutates-already-built-assembly',
    $live1B->resolveTerminal('signet', 'p2pkh') === 'p2pkh-address'
    && $live1B->resolveTerminal('mainnet', 'p2tr-unreviewed') === 'unreviewed-taproot-terminal'
    && $live1B->resolveTerminal('mainnet', 'p2pkh') === 'native-witness-address'
    && count($live1B->advertisedRoutes()) === 8
);

// 1.7 Candidate 1C (HardcodedClosedAssembly) concrete counterexamples: fails CP-11 Signet & Tier-2 double verification.
$domainFails('area1', '1c-hardcoded-closed-cannot-admit-test-only-signet', 'UNSUPPORTED_INTENT',
    static fn () => $hardcoded1C->derivePublic($signet, 'p2pkh', 'fixture-key', [0, 7]));
$check('area1', '1c-hardcoded-closed-lacks-qualification-and-owned-double-boundaries',
    $hardcoded1C->supportsQualificationProfile('signet') === false
    && $hardcoded1C->supportsOwnedCapabilityDoubleSubstitution() === false
);

// 1.8 Candidate 1D (PublicConsumerCatalogueAssembly) distinguishing control:
// Reuses the exact same internal C2+C3/C4 admission engine as 1A, proving why exposing 1D publicly
// would turn C2 into a public workflow language and admit unreviewed custom routes outside M02 O02 (CP-08/CP-12).
$consumer1DUnreviewed = PublicConsumerCatalogueAssembly::fromConsumerCatalogue(
    $c1SyntheticCat->source,
    $c1SyntheticCat->definitions,
    $c1SyntheticCat->bindingRows,
    ['synthetic-two-results' => true],
    'two-results',
    false,
    false,
    $wiringM06,
);
$check('area1', '1d-public-consumer-catalogue-exposes-c2-publicly-outside-o02',
    $consumer1DUnreviewed->supportedRoutes === ['synthetic/synthetic-two-results']
    && !in_array('synthetic/synthetic-two-results', $assemblyV1->supportedRoutes, true)
);

// =========================================================================
// AREA 2 — Unified NetworkDefinitions & Slim Pre-Materialized 2D Selection
//          (2A refined + O2 vs 2B vs 2C vs 2D)
// =========================================================================

$selector2A = PairedCatalogueSelector::fromBindingRows($shippedDefs, $v1BindingRows, ShippedCatalogues::M07_POLICIES);

// 2.0 Slim runtime surface check (O2): selectById() and selectWithSymbolicRow() removed; O(1) pre-materialized identity!
$check('area2', '2a-o2-slim-runtime-surface-and-prematerialized-identity',
    !method_exists(PairedCatalogueSelector::class, 'selectById')
    && !method_exists(PairedCatalogueSelector::class, 'selectWithSymbolicRow')
    && $selector2A->select($mainnet, 'p2pkh') === $selector2A->select($mainnet, 'p2pkh')
);

// 2.1 Ordinary case: all 6 valid pairs resolve atomically and integrate directly with C4's 5B public-only verifier & Runtime!
$c4RouteSpecs = [];
foreach ($v1BindingRows as $row) {
    $c4RouteSpecs[] = [$row['root'], $row['targets'], $row['network'], $row['policy']];
}
$publicDescFrom2A = $selector2A->toPublicEntryDescriptor();
$c4VerifiedRoutes = verifyPublicRoutes($v1Source, $c4RouteSpecs, false, true);
$c4EntryEdges = ['derive-public-address' => []];
$c4PublicEntry = verifyPublicEntryDescriptor($publicDescFrom2A, $c4VerifiedRoutes, $c4EntryEdges);
$c4VerifiedPublicOnly = [
    'routes' => $c4VerifiedRoutes,
    'entries' => ['derive-public-address' => $c4PublicEntry],
];
$c4Networks = ['mainnet' => $mainnet, 'testnet' => $testnet];

foreach (['mainnet' => $mainnet, 'testnet' => $testnet] as $netId => $netDef) {
    foreach ($expectedTerminals as $policy => $terminal) {
        $selObj = $selector2A->select($netDef, $policy);

        $c4Runtime = new C4Runtime($c4VerifiedPublicOnly, $c4Networks, []);
        $c4Res = $c4Runtime->derivePublic($selObj->network, $selObj->policy, 'fixture-key', [0, 7]);

        $check('area2', "2a-paired-selection-and-c4-5b-integration-$netId-$policy",
            $selObj->network === $netDef
            && $selObj->policy === $policy
            && $selObj->root === 'public-address'
            && $selObj->targets === [['at' => ['encode'], 'composition' => $terminal]]
            && $selObj->routeKey === "$netId/$policy"
            && $c4Res['network'] === $netId
            && $c4Res['policy'] === $policy
            && $c4Runtime->boundRouteNetworks === [$netId]
        );
    }
}

// 2.2 CP-2.1 & CP-2.2 setup rejections on PairedCatalogueSelector::fromBindingRows():
// non-list associative map, empty list, missing/extra fields, duplicate (network, policy) route, duplicate target `at` path!
$assocMapRows = ['mainnet/p2pkh' => $v1BindingRows[0]];
$rejects('area2', '2a-cp21-rejects-associative-map-binding-rows', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, $assocMapRows, ShippedCatalogues::M07_POLICIES), 'entries-not-list');
$rejects('area2', '2a-cp21-rejects-empty-binding-rows', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, [], ShippedCatalogues::M07_POLICIES), 'entries-not-list');

$missingFieldRow = $v1BindingRows[0];
unset($missingFieldRow['targets']);
$rejects('area2', '2a-cp21-rejects-missing-field-in-binding-row', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, [$missingFieldRow], ShippedCatalogues::M07_POLICIES), 'missing-map-field');

$extraFieldRow = $v1BindingRows[0] + ['extraField' => 'bad'];
$rejects('area2', '2a-cp21-rejects-extra-field-in-binding-row', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, [$extraFieldRow], ShippedCatalogues::M07_POLICIES), 'unknown-map-field');

$rejects('area2', '2a-cp21-rejects-duplicate-network-policy-route', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, [$v1BindingRows[0], $v1BindingRows[0]], ShippedCatalogues::M07_POLICIES), 'duplicate-intent-binding');

$dupTargetRow = $v1BindingRows[0];
$dupTargetRow['targets'] = [
    ['at' => ['encode'], 'composition' => 'p2pkh-address'],
    ['at' => ['encode'], 'composition' => 'p2pkh-address'],
];
$rejects('area2', '2a-cp22-rejects-duplicate-occurrence-target-path', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, [$dupTargetRow], ShippedCatalogues::M07_POLICIES), 'duplicate-occurrence-binding');

$dupNestedTargetRow = $v1BindingRows[0];
$dupNestedTargetRow['targets'] = [
    ['at' => ['left', 'end'], 'composition' => 'p2pkh-address'],
    ['at' => ['left', 'end'], 'composition' => 'nested-witness-address'],
];
$rejects('area2', '2a-cp22-rejects-duplicate-nested-occurrence-target-path', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, [$dupNestedTargetRow], ShippedCatalogues::M07_POLICIES), 'duplicate-occurrence-binding');

// F6 + N1 + N3 regressions: unified ProvisioningException('INVALID_DEFINITION', ...) for setup policy/allowlist/identifier defects.
$rejects('area2', '2a-f6-rejects-false-policy-allowlist-entry', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, [$v1BindingRows[0]], ['p2pkh' => false]), 'unsupported-policy');
$rejects('area2', '2a-n3-selector-rejects-non-bool-policy-allowlist-value', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, [$v1BindingRows[0]], ['p2pkh' => 1]), 'invalid-policy-allowlist');
$badSynthPolicyRow = [
    'network' => 'mainnet',
    'policy' => 'p2pkh/evil',
    'set' => 'synth_bad_pol',
    'root' => 'public-address',
    'targets' => [['at' => ['encode'], 'composition' => 'p2pkh-address']],
];
$rejects('area2', '2a-f6-rejects-invalid-policy-identifier-in-synthetic-mode', 'INVALID_DEFINITION',
    static fn () => PairedCatalogueSelector::fromBindingRows($shippedDefs, [$badSynthPolicyRow], null, false), 'invalid-identifier');

// N1 regression: unknown route keys on selectByRouteKey(), provenanceForRoute(), admittedPlanRecord()
// throw unified ProvisioningException('UNSUPPORTED_INTENT', 'missing-route') (never OwnershipRejected).
$rejects('area2', '2a-n1-selectByRouteKey-missing-route-throws-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $selector2A->selectByRouteKey('signet/p2pkh'), 'missing-route');
$rejects('area2', '2a-n1-shipped-provenanceForRoute-missing-route-throws-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->provenanceForRoute('signet/p2pkh'), 'missing-route');
$rejects('area2', '2a-n1-shipped-admittedPlanRecord-missing-route-throws-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->admittedPlanRecord('signet/p2pkh'), 'missing-route');
$rejects('area2', '2a-n1-qual-provenanceForRoute-missing-route-throws-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $signetAssembly->provenanceForRoute('regtest/p2pkh'), 'missing-route');
$rejects('area2', '2a-n1-qual-admittedPlanRecord-missing-route-throws-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $signetAssembly->admittedPlanRecord('regtest/p2pkh'), 'missing-route');

// 2.3 Reordered-but-equivalent ImmutableNetworkDefinition MUST SUCCEED under value-based equivalence!
$reorderedMainnetEntries = array_reverse(ShippedCatalogues::mainnetEntries());
foreach ($reorderedMainnetEntries as &$pair) {
    if ($pair[0] === 'publicVersions') {
        $pair[1] = array_reverse($pair[1]);
    }
}
unset($pair);
$reorderedMainnet = Network::fromEntries($reorderedMainnetEntries);
$reorderedSel = $selector2A->select($reorderedMainnet, 'p2pkh');
$check('area2', '2a-reordered-equivalent-definition-succeeds',
    $reorderedSel === $selector2A->select($mainnet, 'p2pkh')
    && $reorderedSel->network->semanticallyEquals($mainnet)
    && $reorderedSel->routeKey === 'mainnet/p2pkh'
);

// 2.4 Distinguishing controls for 2A explicit machine-readable rejections (unified ProvisioningException).
$rejects('area2', '2a-rejects-missing-network-by-object', 'UNSUPPORTED_INTENT',
    static fn () => $selector2A->select($signet, 'p2pkh'), 'unsupported-intent');

// Same-identifier tampered parameters (ALL 4 fields individually).
$tamperCases = [
    'p2pkhVersion' => static function (array $entries): array {
        $entries[1] = ['p2pkhVersion', '6f'];
        return $entries;
    },
    'p2shVersion' => static function (array $entries): array {
        $entries[2] = ['p2shVersion', 'c4'];
        return $entries;
    },
    'segwitHrp' => static function (array $entries): array {
        $entries[3] = ['segwitHrp', 'tb'];
        return $entries;
    },
    'publicVersions' => static function (array $entries): array {
        $entries[4] = ['publicVersions', [
            ['043587cf', 'p2pkh'],
            ['049d7cb2', 'p2sh-p2wpkh'],
            ['04b24746', 'p2wpkh'],
        ]];
        return $entries;
    },
];
$tamperedDefs = [];
foreach ($tamperCases as $field => $mutate) {
    $tampered = Network::fromEntries($mutate(ShippedCatalogues::mainnetEntries()));
    $tamperedDefs[$field] = $tampered;
    $rejects('area2', "2a-select-rejects-same-id-tampered-$field", 'INVALID_DEFINITION',
        static fn () => $selector2A->select($tampered, 'p2pkh'), 'conflicting-network-definition');
}

foreach (['p2tr', 'P2PKH', 'unknown-policy'] as $badPolicy) {
    $rejects('area2', "2a-rejects-unknown-policy-$badPolicy", 'UNSUPPORTED_INTENT',
        static fn () => $selector2A->select($mainnet, $badPolicy), 'unsupported-intent');
}

$stringableMainnet = new class implements \Stringable {
    public function __toString(): string { return 'mainnet'; }
};
$stringablePolicy = new class implements \Stringable {
    public function __toString(): string { return 'p2pkh'; }
};
/** @var \Closure(PairedCatalogueSelector, mixed, mixed): mixed $weakSelect */
$weakSelect = eval(<<<'PHP'
    declare(strict_types=0);
    namespace M05C5Lab;
    return static fn (PairedCatalogueSelector $s, mixed $net, mixed $pol): mixed => $s->select($net, $pol);
    PHP);

foreach (['empty-string' => '', 'bool-true' => true, 'int-42' => 42, 'null' => null, 'stringable' => $stringableMainnet] as $label => $badNet) {
    $rejects('area2', "2a-select-rejects-$label-non-definition", 'MALFORMED_INPUT',
        static fn () => $weakSelect($selector2A, $badNet, 'p2pkh'), 'non-network-definition');
}
foreach (['bool-policy' => true, 'int-policy' => 7, 'stringable-policy' => $stringablePolicy] as $label => $badPol) {
    $rejects('area2', "2a-select-rejects-$label", 'MALFORMED_INPUT',
        static fn () => $weakSelect($selector2A, $mainnet, $badPol), 'invalid-policy-type');
}
// F6 taxonomy alignment: empty string policy is a well-typed unsupported string -> UNSUPPORTED_INTENT.
$rejects('area2', '2a-f6-select-empty-policy-throws-unsupported-intent', 'UNSUPPORTED_INTENT',
    static fn () => $weakSelect($selector2A, $mainnet, ''), 'unsupported-intent');

// F2 regression: Stage-1 raw validation precedence in executeVerifiedPublicRoute() (M02 O06).
$domainFails('area2', '2a-f2-precedence-tampered-network-beats-empty-path', 'INVALID_DEFINITION',
    static fn () => $assemblyV1->derivePublic($tamperedDefs['p2pkhVersion'], 'p2pkh', 'fixture-key', []));
$domainFails('area2', '2a-f2-precedence-unknown-network-beats-empty-path', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->derivePublic($signet, 'p2pkh', 'fixture-key', []));
$domainFails('area2', '2a-f2-precedence-unsupported-policy-beats-empty-key', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->derivePublic($mainnet, 'p2tr', '', [0]));
$domainFails('area2', '2a-f2-precedence-empty-policy-beats-empty-key', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->derivePublic($mainnet, '', '', [0]));
$domainFails('area2', '2a-f2-precedence-non-string-policy-beats-empty-key', 'MALFORMED_INPUT',
    static fn () => $assemblyV1->derivePublic($mainnet, 123, '', [0]));

// 2.5 Candidate 2B (SplitSymbolicSelector) distinguishing counterexamples.
$selector2B = new SplitSymbolicSelector($v1BindingRows);
$symbolicMainnetP2pkh = $selector2B->selectSymbolic('mainnet', 'p2pkh');
$splitSwapped = $selector2B->attachSeparately($symbolicMainnetP2pkh, $testnet, identifierOnlyCheck: false);
$splitTamperedIdOnly = $selector2B->attachSeparately($symbolicMainnetP2pkh, $tamperedDefs['p2pkhVersion'], identifierOnlyCheck: true);
$splitTamperedHrpIdOnly = $selector2B->attachSeparately($symbolicMainnetP2pkh, $tamperedDefs['segwitHrp'], identifierOnlyCheck: true);
$splitTamperedVersionsIdOnly = $selector2B->attachSeparately($symbolicMainnetP2pkh, $tamperedDefs['publicVersions'], identifierOnlyCheck: true);

$check('area2', '2b-split-selection-permits-mainnet-with-testnet-definition',
    $splitSwapped['symbolicNetwork'] === 'mainnet'
    && $splitSwapped['attachedDefinition']->identifier === 'testnet'
    && $splitSwapped['attachedDefinition']->p2pkhVersion === "\x6f"
);
$check('area2', '2b-identifier-only-check-permits-tampered-mainnet-definitions',
    $splitTamperedIdOnly['attachedDefinition']->identifier === 'mainnet'
    && $splitTamperedIdOnly['attachedDefinition']->p2pkhVersion === "\x6f"
    && $splitTamperedHrpIdOnly['attachedDefinition']->segwitHrp === 'tb'
    && $splitTamperedVersionsIdOnly['attachedDefinition']->versionsByPolicy()['p2pkh'] === '043587cf'
);

// 2.6 Candidate 2C (PrefixInferredSelector) distinguishing counterexamples (M02 O02 / O05).
$ordinaryPrefixes = [
    'xpub661MyMwAqRbcF' => ['mainnet', 'p2pkh'],
    'ypub6Ww3ibxVfGzLr' => ['mainnet', 'p2sh-p2wpkh'],
    'zpub6rFR7y4Q2AijB' => ['mainnet', 'p2wpkh'],
    'tpubD6NzVbkrYhZ4X' => ['testnet', 'p2pkh'],
    'upub57Wa4MvRPNyAh' => ['testnet', 'p2sh-p2wpkh'],
    'vpub5SLqN2bLY4WeZ' => ['testnet', 'p2wpkh'],
];
foreach ($ordinaryPrefixes as $keySample => [$expNet, $expPol]) {
    $inferred = PrefixInferredSelector::inferFromKeyPrefix($keySample);
    $check('area2', "2c-ordinary-prefix-$expNet-$expPol",
        $inferred['network'] === $expNet && $inferred['policy'] === $expPol);
}
$signetTpubInferred = PrefixInferredSelector::inferFromKeyPrefix('tpubD6NzVbkrYhZ4SignetKey');
$signetVpubInferred = PrefixInferredSelector::inferFromKeyPrefix('vpub5SLqN2bLY4WeSignetKey');
$wrongIntentInferred = PrefixInferredSelector::inferFromKeyPrefix('xpub661MyMwAqRbcFCallerMeantP2wpkh');
$check('area2', '2c-violates-o05-misclassifies-signet-as-testnet',
    $signet->versionsByPolicy() === $testnet->versionsByPolicy()
    && $signetTpubInferred['network'] === 'testnet'
    && $signetVpubInferred['network'] === 'testnet'
);
$check('area2', '2c-violates-o02-silently-overrides-caller-explicit-intent',
    $wrongIntentInferred['network'] === 'mainnet'
    && $wrongIntentInferred['policy'] === 'p2pkh'
);

// 2.7 Candidate 2D (RowEmbeddedNetworkSelector) distinguishing counterexample:
// Embedding ImmutableNetworkDefinition per binding row permits cross-policy divergence under one 'mainnet' ID!
$selector2D = new RowEmbeddedNetworkSelector([
    [
        'network' => $mainnet,
        'policy' => 'p2pkh',
        'root' => 'public-address',
        'targets' => [['at' => ['encode'], 'composition' => 'p2pkh-address']],
    ],
    [
        'network' => $tamperedDefs['segwitHrp'], // also identifier 'mainnet', but segwitHrp='tb'!
        'policy' => 'p2wpkh',
        'root' => 'public-address',
        'targets' => [['at' => ['encode'], 'composition' => 'native-witness-address']],
    ],
]);
$def2DP2pkh = $selector2D->definitionFor('mainnet', 'p2pkh');
$def2DP2wpkh = $selector2D->definitionFor('mainnet', 'p2wpkh');
$check('area2', '2d-row-embedded-network-permits-cross-policy-divergence-under-mainnet',
    $def2DP2pkh->identifier === 'mainnet'
    && $def2DP2wpkh->identifier === 'mainnet'
    && $def2DP2pkh->segwitHrp === 'bc'
    && $def2DP2wpkh->segwitHrp === 'tb'
    && !$def2DP2pkh->semanticallyEquals($def2DP2wpkh)
);

// =========================================================================
// AREA 3 — Hardened Auditor Source Recovery (3A + O3/O4 vs 3B vs 3C vs AO3)
// =========================================================================

$selectedFlows = require __DIR__ . '/authoring-lab/selected.php';
$pairTargets = [
    ['at' => ['left', 'end'], 'composition' => 'result-a'],
    ['at' => ['right', 'end'], 'composition' => 'result-b'],
];

// 3.1 finish vs finish-copy distinguishing check (directly addressing probe-source-retention.php).
$alternateFlows = $selectedFlows;
$selectedIds = array_column($alternateFlows, 'id');
$finishIdx = array_search('finish', $selectedIds, true);
$pairIdx = array_search('pair', $selectedIds, true);
$finishCopy = $alternateFlows[$finishIdx];
$finishCopy['id'] = 'finish-copy';
$alternateFlows[] = $finishCopy;
$alternateFlows[$pairIdx]['steps'][1]['composition'] = 'finish-copy';

$recPairOrig = SourceRecovery::admitStandalone($selectedFlows, 'pair', $pairTargets, 'synthetic', 'pair_orig');
$recPairAlt = SourceRecovery::admitStandalone($alternateFlows, 'pair', $pairTargets, 'synthetic', 'pair_alt');

$check('area3', '3a-finish-vs-finish-copy-identical-expanded-nodes-distinguished-by-digest-and-occurrence-map',
    planShapeEqual($recPairOrig->plan, $recPairAlt->plan) === true
    && $recPairOrig->provenance->catalogueDigest !== $recPairAlt->provenance->catalogueDigest
    && $recPairOrig->provenance->compositionAt(['left']) === 'finish'
    && $recPairOrig->provenance->compositionAt(['right']) === 'finish'
    && $recPairAlt->provenance->compositionAt(['left']) === 'finish'
    && $recPairAlt->provenance->compositionAt(['right']) === 'finish-copy'
    && $recPairOrig->provenance->compositionAt(['right', 'end']) === 'result-b'
    && $recPairAlt->provenance->compositionAt(['right', 'end']) === 'result-b'
);

// 3.2 O3 zero-allocation exact-order streaming SHA-256: rejects ALL reorderings (outputs, inputs, catalogue entries, steps).
$reorderedOutputs = $selectedFlows;
$reorderedOutputs[$pairIdx]['outputs'] = array_reverse($reorderedOutputs[$pairIdx]['outputs']);
$check('area3', '3a-o3-exact-digest-rejects-reordered-outputs',
    exactCatalogueDigest($selectedFlows) !== exactCatalogueDigest($reorderedOutputs)
);
$rejects('area3', '3a-o3-verify-rejects-reordered-outputs', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($recPairOrig, $reorderedOutputs, $pairTargets));

$reorderedInputs = $v1Source;
$reorderedInputs[1]['steps'][1]['inputs'] = array_reverse($reorderedInputs[1]['steps'][1]['inputs']);
$mainnetP2pkhRecord = $assemblyV1->admittedPlanRecord('mainnet/p2pkh');
$mainnetP2pkhTargets = $assemblyV1->selectionForRoute('mainnet/p2pkh')->targets;
$check('area3', '3a-o3-exact-digest-rejects-reordered-step-inputs',
    exactCatalogueDigest($v1Source) !== exactCatalogueDigest($reorderedInputs)
);
$rejects('area3', '3a-o3-verify-rejects-reordered-step-inputs', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($mainnetP2pkhRecord, $reorderedInputs, $mainnetP2pkhTargets));

$reorderedCatalogue = array_reverse($v1Source);
$check('area3', '3a-o3-exact-digest-rejects-reordered-catalogue-entries',
    exactCatalogueDigest($v1Source) !== exactCatalogueDigest($reorderedCatalogue)
);
$rejects('area3', '3a-o3-verify-rejects-reordered-catalogue-entries', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($mainnetP2pkhRecord, $reorderedCatalogue, $mainnetP2pkhTargets));

$reorderedPairSteps = $selectedFlows;
$reorderedPairSteps[$pairIdx]['steps'] = array_reverse($reorderedPairSteps[$pairIdx]['steps']);
$reorderedHashSteps = $v1Source;
$reorderedHashSteps[0]['steps'] = array_reverse($reorderedHashSteps[0]['steps']);
$check('area3', '3a-o3-exact-digest-sensitive-to-step-execution-order',
    exactCatalogueDigest($selectedFlows) !== exactCatalogueDigest($reorderedPairSteps)
    && exactCatalogueDigest($v1Source) !== exactCatalogueDigest($reorderedHashSteps)
);

// 3.2b AO3 negative control (json_encode / serialize pitfalls).
$check('area3', 'ao3-json-encode-collides-distinct-php-types-and-serialize-differs',
    JsonSerializeDigestPitfallControl::jsonDigest(['0' => 'a', '1' => 'b']) === JsonSerializeDigestPitfallControl::jsonDigest(['a', 'b'])
    && JsonSerializeDigestPitfallControl::jsonDigest(['version' => 1.0]) === JsonSerializeDigestPitfallControl::jsonDigest(['version' => 1])
    && JsonSerializeDigestPitfallControl::phpSerializeDigest(['version' => 1.0]) !== JsonSerializeDigestPitfallControl::phpSerializeDigest(['version' => 1])
);

// 3.2c O4 deduplicated immutable PlanProvenance across routes sharing (set, root, targetsDigest).
$check('area3', '3a-o4-plan-provenance-deduplicated-across-identical-policy-routes',
    $assemblyV1->provenanceForRoute('mainnet/p2pkh') === $assemblyV1->provenanceForRoute('testnet/p2pkh')
    && $assemblyV1->provenanceForRoute('mainnet/p2sh-p2wpkh') === $assemblyV1->provenanceForRoute('testnet/p2sh-p2wpkh')
    && $assemblyV1->provenanceForRoute('mainnet/p2wpkh') === $assemblyV1->provenanceForRoute('testnet/p2wpkh')
    && $assemblyV1->provenanceForRoute('mainnet/p2pkh') !== $assemblyV1->provenanceForRoute('mainnet/p2wpkh')
    && $assemblyM06->provenanceForRoute('mainnet/p2pkh') === $assemblyM06->provenanceForRoute('testnet/p2pkh')
);

// 3.3 CP-3.2 Independent shipped source recovery across ALL 6 routes on M07 and ALL 2 routes on M06.
foreach ([$assemblyV1, $assemblyM06] as $shippedAsm) {
    foreach ($shippedAsm->supportedRoutes as $routeKey) {
        $report = SourceRecovery::recoverShipped($shippedAsm, $routeKey);
        $prov = $shippedAsm->provenanceForRoute($routeKey);
        $check('area3', "3a-cp32-shipped-recovery-{$shippedAsm->revisionId}-$routeKey",
            $prov instanceof PlanProvenance
            && $report->catalogueDigest === $shippedAsm->catalogueDigest
            && $report->revisionId === $shippedAsm->revisionId
            && $report->occurrenceCompositionMap === $prov->occurrenceCompositionMap
            && $report->replayedNodeCount > 0
        );
    }
}

// 3.3b CP-3.2 negative tests: tampered bindingSetId OR tampered targets on a record claiming a shipped revision MUST be caught!
$tamperedSetProv = new PlanProvenance(
    $mainnetP2pkhRecord->provenance->catalogueDigest,
    'tampered_binding_set',
    $mainnetP2pkhRecord->provenance->rootCompositionId,
    $mainnetP2pkhRecord->provenance->targetsDigest,
    $mainnetP2pkhRecord->provenance->occurrenceCompositionMap,
    ShippedCatalogues::REVISION_M07_V1,
);
$tamperedSetRecord = new AdmittedPlanRecord(
    $mainnetP2pkhRecord->plan,
    $tamperedSetProv,
    'mainnet',
    'p2pkh',
    true,
);
$rejects('area3', '3a-cp32-rejects-tampered-binding-set-claiming-shipped-revision', 'provenance-mismatch',
    static fn () => SourceRecovery::verifyShippedRecord($tamperedSetRecord, 'mainnet/p2pkh'));

// Build a self-consistent record with p2wpkh targets claiming to be shipped route mainnet/p2pkh!
$mainnetP2wpkhRecord = $assemblyV1->admittedPlanRecord('mainnet/p2wpkh');
$tamperedTargetsRecord = new AdmittedPlanRecord(
    $mainnetP2wpkhRecord->plan,
    $mainnetP2wpkhRecord->provenance,
    'mainnet',
    'p2pkh',
    true,
);
$rejects('area3', '3a-cp32-rejects-tampered-targets-claiming-shipped-route', 'provenance-mismatch',
    static fn () => SourceRecovery::verifyShippedRecord($tamperedTargetsRecord, 'mainnet/p2pkh'));

// F1 regression: forged c4Mode=false record claiming shipped revision MUST fail verifyShippedRecord()!
$forgedNonC4Shipped = new AdmittedPlanRecord(
    $mainnetP2pkhRecord->plan,
    $mainnetP2pkhRecord->provenance,
    'mainnet',
    'p2pkh',
    false,
);
$rejects('area3', '3a-f1-rejects-forged-non-c4-record-claiming-shipped-revision', 'provenance-mismatch',
    static fn () => SourceRecovery::verifyShippedRecord($forgedNonC4Shipped, 'mainnet/p2pkh'));

// F1 regression: standalone public-address admitted with expectedPolicy='p2pkh' round-trips through capture & verify!
$standaloneP2pkhCapture = new AuditSourceCapture();
$standaloneP2pkhTargets = [['at' => ['encode'], 'composition' => 'p2pkh-address']];
$standaloneP2pkhRec = SourceRecovery::admitStandalone(
    $selectedFlows,
    'public-address',
    $standaloneP2pkhTargets,
    'mainnet',
    'standalone_p2pkh_set',
    'p2pkh',
    $standaloneP2pkhCapture,
);
$standaloneP2pkhCapReport = SourceRecovery::recoverFromCapture($standaloneP2pkhRec, $standaloneP2pkhCapture);
$standaloneP2pkhDirectReport = SourceRecovery::verifyRecoveredSource($standaloneP2pkhRec, $selectedFlows, $standaloneP2pkhTargets);
$check('area3', '3a-f1-standalone-public-address-with-policy-roundtrips-capture-and-verify',
    $standaloneP2pkhRec->c4Mode === false
    && $standaloneP2pkhRec->policy === 'p2pkh'
    && $standaloneP2pkhCapReport->catalogueDigest === $standaloneP2pkhRec->provenance->catalogueDigest
    && $standaloneP2pkhDirectReport->catalogueDigest === $standaloneP2pkhRec->provenance->catalogueDigest
    && $standaloneP2pkhCapReport->replayedNodeCount === 8
);

// F1 follow-up regression: QualificationAssembly with c4PublicAddressMode: false + expectedBodyContract: 'public-address'
// (C3 3-flow M06 subset from selected.php + m06BindingRows + wiringM06) builds cleanly and verifies via SourceRecovery!
$c3M06Source = [$selectedFlows[0], $selectedFlows[1], $selectedFlows[2]];
$c3M06Capture = new AuditSourceCapture();
$c3M06Cat = QualificationCatalogue::fromInMemory(
    'c3-non-c4-public-address-m06',
    $c3M06Source,
    $shippedDefs,
    $m06BindingRows,
    ShippedCatalogues::M06_P2PKH_POLICIES,
    'public-address',
    true,
    false,
    REQUIRED_M06_P2PKH_CONTRACTS,
);
$c3M06Asm = QualificationAssembly::build($c3M06Cat, $wiringM06, [], $c3M06Capture);
$c3M06Rec = $c3M06Asm->admittedPlanRecord('mainnet/p2pkh');
$c3M06DirectReport = SourceRecovery::verifyRecoveredSource($c3M06Rec, $c3M06Source, $m06BindingRows[0]['targets']);
$c3M06CapReport = SourceRecovery::recoverFromCapture($c3M06Rec, $c3M06Capture);
$check('area3', '3a-f1-non-c4-qualification-public-address-assembly-builds-and-verifies',
    $c3M06Rec->c4Mode === false
    && $c3M06Rec->policy === 'p2pkh'
    && $c3M06DirectReport->catalogueDigest === $c3M06Asm->catalogueDigest
    && $c3M06CapReport->catalogueDigest === $c3M06Asm->catalogueDigest
    && $c3M06DirectReport->replayedNodeCount === 8
    && $c3M06CapReport->replayedNodeCount === 8
);

// 3.3c CP-3.4 Injective PlanProvenance::compositionAt(mixed $occurrencePath) rejections.
$p2pkhProv = $assemblyV1->provenanceForRoute('mainnet/p2pkh');
$strEncode = new class implements \Stringable {
    public function __toString(): string { return 'encode'; }
};
foreach ([
    'slash-in-segment' => ['encode/scripthash'],
    'nul-in-segment' => ["encode\0x"],
    'empty-list' => [],
    'empty-segment' => [''],
    'non-list-string' => 'encode',
    'assoc-array' => ['at' => 'encode'],
    'int-segment' => [123],
    'bool-segment' => [true],
    'stringable-segment' => [$strEncode],
] as $label => $badPath) {
    $rejects('area3', "3a-cp34-compositionAt-rejects-$label", 'invalid-occurrence-path',
        static fn () => $p2pkhProv->compositionAt($badPath));
}
$check('area3', '3a-cp34-compositionAt-valid-nested-lookup',
    $assemblyV1->provenanceForRoute('mainnet/p2sh-p2wpkh')->compositionAt(['encode', 'scripthash']) === 'hash160'
    && $assemblyV1->provenanceForRoute('mainnet/p2sh-p2wpkh')->compositionAt(['encode']) === 'nested-witness-address'
    && $assemblyV1->provenanceForRoute('mainnet/p2sh-p2wpkh')->compositionAt(['nonexistent']) === null
);

// 3.4 Tampering & mutation checks on SourceRecovery::verifyRecoveredSource().
$rejects('area3', '3a-verify-rejects-pair-step-order-mutation', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($recPairOrig, $reorderedPairSteps, $pairTargets));
$rejects('area3', '3a-verify-rejects-hash160-step-order-mutation', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($mainnetP2pkhRecord, $reorderedHashSteps, $mainnetP2pkhTargets));
$rejects('area3', '3a-verify-rejects-composition-rename-finish-copy', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($recPairOrig, $alternateFlows, $pairTargets));

$swappedPairOutputs = $selectedFlows;
$swappedPairOutputs[$pairIdx]['outputs'] = [
    ['first' => ['step' => 'right', 'output' => 'result']],
    ['second' => ['step' => 'left', 'output' => 'result']],
];
$rejects('area3', '3a-verify-rejects-swapped-pair-output-binding', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($recPairOrig, $swappedPairOutputs, $pairTargets));

$swappedParamBinding = $v1Source;
$swappedParamBinding[2]['steps'][0]['parameters'][0]['version']['field'] = 'p2shVersion';
$rejects('area3', '3a-verify-rejects-swapped-network-field-binding', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($mainnetP2pkhRecord, $swappedParamBinding, $mainnetP2pkhTargets));

$swappedPairTargets = [
    ['at' => ['left', 'end'], 'composition' => 'result-b'],
    ['at' => ['right', 'end'], 'composition' => 'result-a'],
];
$rejects('area3', '3a-verify-rejects-changed-pair-intent-target', 'provenance-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($recPairOrig, $selectedFlows, $swappedPairTargets));
$rejects('area3', '3a-verify-rejects-changed-bitcoin-intent-target', 'provenance-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource(
        $mainnetP2pkhRecord,
        $v1Source,
        [['at' => ['encode'], 'composition' => 'native-witness-address']]
    ));

$v2Source = QualificationCatalogue::c4BitcoinDeclarationsV2();
$rejects('area3', '3a-verify-rejects-unrelated-v2-source-for-v1-plan', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($mainnetP2pkhRecord, $v2Source, $mainnetP2pkhTargets));
$rejects('area3', '3a-verify-rejects-unrelated-selected-source-for-v1-plan', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($mainnetP2pkhRecord, $selectedFlows, $mainnetP2pkhTargets));

// Tampered admitted plan control (same provenance digest, altered capability node in admitted record).
$tamperedNodes = $mainnetP2pkhRecord->plan['nodes'];
$firstNode = $tamperedNodes[0];
$tamperedNodes[0] = new ProbeCapabilityNode(
    ['tampered'],
    $firstNode->capability,
    $firstNode->inputs,
    $firstNode->parameters
);
$tamperedRecord = new AdmittedPlanRecord(
    ['nodes' => $tamperedNodes, 'outputs' => $mainnetP2pkhRecord->plan['outputs']],
    $mainnetP2pkhRecord->provenance,
    $mainnetP2pkhRecord->networkId,
    $mainnetP2pkhRecord->policy,
    true,
);
$rejects('area3', '3a-verify-rejects-tampered-admitted-plan-on-replay', 'replay-plan-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($tamperedRecord, $v1Source, $mainnetP2pkhTargets));

// 3.5 CP-3.1 Post-admission dynamic capture of (source, targets) + non-pollution on rejected invalid declarations!
$rejectedCapture = new AuditSourceCapture();
$badStandaloneDigest = exactCatalogueDigest($badSignetDropSha);
$rejects('area3', '3a-cp31-rejected-standalone-does-not-pollute-capture', 'invalid-hash160-lineage',
    static fn () => SourceRecovery::admitStandalone($badSignetDropSha, 'hash160', [], 'mainnet', 'bad_set', null, $rejectedCapture));
$check('area3', '3a-cp31-standalone-capture-clean-after-rejection', !$rejectedCapture->hasDigest($badStandaloneDigest));

$badAsmDigest = exactCatalogueDigest($badSignetRoleSwap);
$rejects('area3', '3a-cp31-rejected-assembly-does-not-pollute-capture', 'parameter-role-mismatch',
    static fn () => QualificationAssembly::build(QualificationCatalogue::withSignetProfile($badSignetRoleSwap), $wiringM07, [], $rejectedCapture));
$check('area3', '3a-cp31-assembly-capture-clean-after-rejection', !$rejectedCapture->hasDigest($badAsmDigest));

// Valid dynamic standalone declaration captured post-admission; recoverFromCapture($record, $capture) needs NO external $targets!
$dynamicSource = [
    [
        'id' => 'dyn-leaf-alpha',
        'contract' => 'make-result',
        'steps' => [[
            'id' => 'emitA',
            'capability' => 'make-result',
            'inputs' => [['address' => ['input' => 'address']]],
            'parameters' => [],
        ]],
        'outputs' => [['result' => ['step' => 'emitA', 'output' => 'result']]],
    ],
    [
        'id' => 'dyn-leaf-beta',
        'contract' => 'make-result',
        'steps' => [[
            'id' => 'emitB',
            'capability' => 'second-result-fixture',
            'inputs' => [['address' => ['input' => 'address']]],
            'parameters' => [],
        ]],
        'outputs' => [['result' => ['step' => 'emitB', 'output' => 'result']]],
    ],
    [
        'id' => 'dyn-slot',
        'contract' => 'make-result',
        'steps' => [[
            'id' => 'choose',
            'intent' => 'make-result',
            'inputs' => [['address' => ['input' => 'address']]],
            'parameters' => [],
        ]],
        'outputs' => [['result' => ['step' => 'choose', 'output' => 'result']]],
    ],
    [
        'id' => 'dyn-pair-root',
        'contract' => 'two-results',
        'steps' => [
            [
                'id' => 'firstBranch',
                'composition' => 'dyn-slot',
                'inputs' => [['address' => ['input' => 'address']]],
                'parameters' => [],
            ],
            [
                'id' => 'secondBranch',
                'composition' => 'dyn-slot',
                'inputs' => [['address' => ['input' => 'address']]],
                'parameters' => [],
            ],
        ],
        'outputs' => [
            ['first' => ['step' => 'firstBranch', 'output' => 'result']],
            ['second' => ['step' => 'secondBranch', 'output' => 'result']],
        ],
    ],
];
$dynamicTargets = [
    ['at' => ['firstBranch', 'choose'], 'composition' => 'dyn-leaf-alpha'],
    ['at' => ['secondBranch', 'choose'], 'composition' => 'dyn-leaf-beta'],
];

$capture = new AuditSourceCapture();
$dynRecord = SourceRecovery::admitStandalone(
    $dynamicSource,
    'dyn-pair-root',
    $dynamicTargets,
    'synthetic',
    'dynamic_audit_set',
    null,
    $capture,
);
// Mutate caller's original dynamic array AND targets immediately after admission.
$dynamicSource[0]['id'] = 'mutated-by-caller';
$dynamicTargets[0]['composition'] = 'mutated-target';

// Recover BOTH source and targets directly from AuditSourceCapture (2-argument call)!
$dynReport = SourceRecovery::recoverFromCapture($dynRecord, $capture);
$recoveredCopy = $dynReport->source();
$exportedFromCapture = $capture->exportForDigest($dynRecord->provenance->catalogueDigest);
$recoveredCopy[0]['id'] = 'mutated-by-auditor-report';
$exportedFromCapture[3]['steps'][0]['id'] = 'mutated-by-auditor-capture';

$dynReportAfterMutation = SourceRecovery::recoverFromCapture($dynRecord, $capture);
$check('area3', '3a-cp31-dynamic-capture-recovers-source-and-targets-with-mutation-isolation',
    $dynRecord->provenance->revisionId === null
    && $capture->hasDigest($dynRecord->provenance->catalogueDigest)
    && $dynReport->catalogueDigest === $dynRecord->provenance->catalogueDigest
    && $dynReportAfterMutation->catalogueDigest === $dynRecord->provenance->catalogueDigest
    && $dynReportAfterMutation->source()[0]['id'] === 'dyn-leaf-alpha'
    && $dynReportAfterMutation->source()[3]['steps'][0]['id'] === 'firstBranch'
    && $dynRecord->provenance->compositionAt(['firstBranch']) === 'dyn-slot'
    && $dynRecord->provenance->compositionAt(['secondBranch', 'choose']) === 'dyn-leaf-beta'
);

// Dynamic C4-shaped assembly capture & full replay via QualificationAssembly + AuditSourceCapture.
$dynC4Source = ShippedCatalogues::c4BitcoinDeclarationsV1();
$dynC4Source[0]['id'] = 'dyn-hash160';
$dynC4Source[1]['steps'][2]['composition'] = 'dyn-hash160';
$dynC4Source[3]['steps'][1]['composition'] = 'dyn-hash160';
$dynC4Capture = new AuditSourceCapture();
$dynC4Cat = QualificationCatalogue::fromInMemory('dyn-c4-audit', $dynC4Source, $shippedDefs, $v1BindingRows);
$dynC4Assembly = QualificationAssembly::build($dynC4Cat, $wiringM07, [], $dynC4Capture);
$dynC4Rec = $dynC4Assembly->admittedPlanRecord('mainnet/p2pkh');
$dynC4Report = SourceRecovery::recoverFromCapture($dynC4Rec, $dynC4Capture);
$check('area3', '3a-cp31-dynamic-c4-assembly-capture-and-full-replay',
    $dynC4Rec->provenance->revisionId === null
    && $dynC4Rec->provenance->compositionAt(['keyhash']) === 'dyn-hash160'
    && count($dynC4Capture->exportBindingRowsForDigest($dynC4Assembly->catalogueDigest)) === 6
    && $dynC4Report->catalogueDigest === $dynC4Assembly->catalogueDigest
    && $dynC4Report->replayedNodeCount === 7
);

// F6 regression: recording two assemblies sharing the same catalogue source (M07 6-route & Signet 9-route)
// into one AuditSourceCapture preserves BOTH binding-row sets without overwriting earlier entries!
$sharedCapture = new AuditSourceCapture();
$m07QualCat = QualificationCatalogue::fromInMemory('m07-shared-capture', $v1Source, $shippedDefs, $v1BindingRows);
$m07QualAsm = QualificationAssembly::build($m07QualCat, $wiringM07, [], $sharedCapture);
$signetSharedAsm = QualificationAssembly::build($signetCat, $wiringM07, [], $sharedCapture);
$allRowSets = $sharedCapture->exportAllBindingRowSetsForDigest($assemblyV1->catalogueDigest);
$rowCounts = array_map(static fn (array $rows): int => count($rows), array_values($allRowSets));
sort($rowCounts);
$check('area3', '3a-f6-capture-preserves-multiple-assemblies-with-same-catalogue-digest',
    $m07QualAsm->catalogueDigest === $signetSharedAsm->catalogueDigest
    && count($allRowSets) === 2
    && $rowCounts === [6, 9]
    && SourceRecovery::recoverFromCapture($m07QualAsm->admittedPlanRecord('mainnet/p2pkh'), $sharedCapture)->replayedNodeCount === 7
    && SourceRecovery::recoverFromCapture($signetSharedAsm->admittedPlanRecord('signet/p2wpkh'), $sharedCapture)->replayedNodeCount === 6
);
$rejects('area3', '3a-f6-capture-ambiguous-binding-rows-requires-rowsDigest', 'ambiguous-captured-binding-rows',
    static fn () => $sharedCapture->exportBindingRowsForDigest($assemblyV1->catalogueDigest));

// 3.6 Candidate 3B (shared detached catalogue snapshot on assembly) functional check.
$asm3B = buildVerifiedAssemblyData(
    $v1Source,
    $shippedDefs,
    $v1BindingRows,
    ShippedCatalogues::M07_POLICIES,
    'public-address',
    true,
    true,
    '3B',
    ShippedCatalogues::REVISION_M07_V1,
);
$check('area3', '3b-shared-snapshot-retained-on-assembly',
    isset($asm3B['retainedSourceSnapshot'])
    && count($asm3B['retainedSourceSnapshot']) === count($v1Source)
    && exactCatalogueDigest($asm3B['retainedSourceSnapshot']) === $asm3B['catalogueDigest']
);

// 3.7 Candidate 3C (digest-only provenance without occurrenceCompositionMap and without dynamic capture) counterexamples.
$asm3C = buildVerifiedAssemblyData(
    $v1Source,
    $shippedDefs,
    $v1BindingRows,
    ShippedCatalogues::M07_POLICIES,
    'public-address',
    true,
    true,
    '3C',
    ShippedCatalogues::REVISION_M07_V1,
);
$prov3C = $asm3C['provenance']['mainnet/p2pkh'];
$dynProv3C = new DigestOnlyProvenance($dynRecord->provenance->catalogueDigest, 'dynamic_audit_set', 'dyn-pair-root', null);

$check('area3', '3c-digest-only-cannot-inspect-occurrence-composition-from-admitted-plan',
    $prov3C instanceof DigestOnlyProvenance
    && !property_exists($prov3C, 'occurrenceCompositionMap')
    && !method_exists($prov3C, 'compositionAt')
);
$rejects('area3', '3c-digest-only-dynamic-declaration-unrecoverable-without-capture', 'dynamic-source-unavailable',
    static fn () => DigestOnlyRecoveryControl::attemptDynamicRecovery($dynProv3C));

// =========================================================================
// AREA 3 — 200-Sample Interleaved Setup Budget Benchmark (Post-PIP00061, O1-O5)
// =========================================================================

$c4PublicDescBaseline = $selector2A->toPublicEntryDescriptor();

$benchModes = [
    'c4-public-only-baseline' => static function () use ($v1Source, $c4RouteSpecs, $c4PublicDescBaseline): array {
        $verifiedRoutes = verifyPublicRoutes($v1Source, $c4RouteSpecs, false, true);
        $entryEdges = ['derive-public-address' => []];
        $publicEntry = verifyPublicEntryDescriptor($c4PublicDescBaseline, $verifiedRoutes, $entryEdges);
        return ['routes' => $verifiedRoutes, 'entry' => $publicEntry];
    },
    'c5-3a-agreed' => static fn (): array => buildVerifiedAssemblyData(
        $v1Source,
        NetworkDefinitions::shipped(),
        $v1BindingRows,
        ShippedCatalogues::M07_POLICIES,
        'public-address',
        true,
        true,
        '3A',
        ShippedCatalogues::REVISION_M07_V1,
    ),
    'c5-3b-shared-snapshot' => static fn (): array => buildVerifiedAssemblyData(
        $v1Source,
        NetworkDefinitions::shipped(),
        $v1BindingRows,
        ShippedCatalogues::M07_POLICIES,
        'public-address',
        true,
        true,
        '3B',
        ShippedCatalogues::REVISION_M07_V1,
    ),
    'c5-3c-digest-only' => static fn (): array => buildVerifiedAssemblyData(
        $v1Source,
        NetworkDefinitions::shipped(),
        $v1BindingRows,
        ShippedCatalogues::M07_POLICIES,
        'public-address',
        true,
        true,
        '3C',
        ShippedCatalogues::REVISION_M07_V1,
    ),
    'c5-m06-p2pkh-clean' => static fn (): array => buildVerifiedAssemblyData(
        $m06Source,
        NetworkDefinitions::shipped(),
        $m06BindingRows,
        ShippedCatalogues::M06_P2PKH_POLICIES,
        'public-address',
        true,
        true,
        '3A',
        ShippedCatalogues::REVISION_M06_P2PKH_V1,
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
    // Strict < 2 ms (2,000,000 ns) and < 128 KiB (131,072 B) thresholds (equality counts as violation).
    $over2ms = $samples[189] >= 2000000;
    $over128KiB = $stats[$name]['peak_B'] >= 131072;
    $stats[$name] += [
        'median_us' => round(($samples[99] + $samples[100]) / 2000, 2),
        'p95_us' => round($samples[189] / 1000, 2),
        'over_2ms' => $over2ms,
        'over_128KiB' => $over128KiB,
    ];
}

$check('benchmark', 'c4-public-only-baseline-within-strict-2ms-128KiB',
    !$stats['c4-public-only-baseline']['over_2ms'] && !$stats['c4-public-only-baseline']['over_128KiB']);
$check('benchmark', 'c5-3a-agreed-within-strict-2ms-128KiB',
    !$stats['c5-3a-agreed']['over_2ms'] && !$stats['c5-3a-agreed']['over_128KiB']);
$check('benchmark', 'c5-m06-p2pkh-clean-within-strict-2ms-128KiB',
    !$stats['c5-m06-p2pkh-clean']['over_2ms'] && !$stats['c5-m06-p2pkh-clean']['over_128KiB']);
$check('benchmark', 'c5-3b-retains-more-heap-than-c5-3a-agreed',
    $stats['c5-3b-shared-snapshot']['retained_B'] > $stats['c5-3a-agreed']['retained_B']);

echo json_encode([
    'php' => PHP_VERSION,
    'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
    'probe' => 'c5-slice3a-ownership-recovery',
    'checks_passed' => count($passed),
    'checks_by_area' => $counts,
    'area1_summary' => [
        'v1_revision' => $assemblyV1->revisionId,
        'v1_digest' => $assemblyV1->catalogueDigest,
        'm06_revision' => $assemblyM06->revisionId,
        'm06_digest' => $assemblyM06->catalogueDigest,
        'm06_flow_count' => count($m06Source),
        'm06_provider_contracts' => count($assemblyM06->inspect()['providerContracts']),
        'v2_qualification_digest' => $assemblyV2->catalogueDigest,
        'v1_expanded_nodes' => $totalV1Nodes,
        'signet_qualification_routes' => count($signetAssembly->supportedRoutes),
        'c1_synthetic_routes' => $c1SyntheticAssembly->supportedRoutes,
    ],
    'area2_summary' => [
        'shipped_paired_routes' => count($selector2A->allSelections()),
        'tampered_fields_tested' => array_keys($tamperCases),
        'c4_5b_verified_routes' => count($c4VerifiedRoutes),
    ],
    'area3_summary' => [
        'finish_vs_finish_copy_expanded_equal' => planShapeEqual($recPairOrig->plan, $recPairAlt->plan),
        'finish_occurrence_right' => $recPairOrig->provenance->compositionAt(['right']),
        'finish_copy_occurrence_right' => $recPairAlt->provenance->compositionAt(['right']),
        'dynamic_capture_digest' => $dynRecord->provenance->catalogueDigest,
        'o4_provenance_dedup_p2pkh_same_object' => $assemblyV1->provenanceForRoute('mainnet/p2pkh') === $assemblyV1->provenanceForRoute('testnet/p2pkh'),
    ],
    'setup_200_samples' => $stats,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
