<?php
declare(strict_types=1);

namespace M05C5Lab;

use M05C2Lab\ProbeCapabilityNode;
use M05C2Lab\Rejected;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C3Lab\SemanticRejected;
use M05C4Entry\Runtime as C4Runtime;
use function M05C4Entry\receivingEntryDescriptor;
use function M05C4Entry\verifyCompleteAssembly;

ob_start();
require_once __DIR__ . '/probe-network-stability.php';
ob_end_clean();
require_once __DIR__ . '/c4-lab/prelude-receiving-checker.php';
require_once __DIR__ . '/c5-lab/ownership-recovery-models.php';

// Offline M05/C5 Slice 1 verification probe (Areas 1, 2, 3 + 200-sample budget benchmark).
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

$rejects = static function (string $area, string $label, string $expectedReason, callable $fn) use ($check): void {
    try {
        $fn();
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

$mainnet = Network::fromEntries(ShippedCatalogues::mainnetEntries());
$testnet = Network::fromEntries(ShippedCatalogues::testnetEntries());
$signet = Network::fromEntries(QualificationCatalogue::signetEntries());
$shippedDefs = ShippedCatalogues::shippedNetworkDefinitions();
$v1Source = ShippedCatalogues::sourceForRevision(ShippedCatalogues::REVISION_M07_V1);
$v1RouteTable = ShippedCatalogues::routeTableForRevision(ShippedCatalogues::REVISION_M07_V1);

// =========================================================================
// AREA 1 — Closed Catalogue Ownership, Versioning & Controlled Audit Boundary
//          (1A vs 1B vs 1C)
// =========================================================================

// 1.1 Ordinary case: all 6 shipped (network, policy) pairs pass validation and symbolic execution
// identically across 1A (ShippedAssemblyFactory), untouched 1B (MutablePublicRegistry), and 1C (HardcodedClosedAssembly).
$assemblyV1 = ShippedAssemblyFactory::build(ShippedCatalogues::REVISION_M07_V1);
$hardcoded1C = HardcodedClosedAssembly::create();
$registry1B = new MutablePublicRegistry();
$live1B = $registry1B->buildLiveAssembly();

$v1Inspect = $assemblyV1->inspect();
$totalV1Nodes = array_sum(array_map(static fn (array $r): int => count($r['nodes']), $v1Inspect['routes']));
$check('area1', '1a-shipped-v1-metadata-and-46-c4-nodes',
    $assemblyV1->revisionId === ShippedCatalogues::REVISION_M07_V1
    && $assemblyV1->boundaryKind === 'shipped'
    && count($assemblyV1->supportedRoutes) === 6
    && $totalV1Nodes === 46
    && strlen($assemblyV1->catalogueDigest) === 64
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
        $term1B = $live1B->resolveTerminal($netId, $policy);
        $v1Outputs["$netId/$policy"] = $res1A;

        $check('area1', "ordinary-parity-$netId-$policy",
            $res1A === $res1C
            && $res1A['network'] === $netId
            && $res1A['policy'] === $policy
            && $res1A['relativePath'] === [0, 7]
            && $term1B === $terminal
            && $log->boundNetworks === [$netId]
            && $log->doubleCalls === []
        );
    }
}

// 1.1b M06 single-policy subset (mainnet/testnet x p2pkh only).
$assemblyM06 = ShippedAssemblyFactory::build(ShippedCatalogues::REVISION_M06_P2PKH_V1);
$check('area1', '1a-m06-subset-admits-only-p2pkh',
    $assemblyM06->supportedRoutes === ['mainnet/p2pkh', 'testnet/p2pkh']
    && $assemblyM06->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]) === $v1Outputs['mainnet/p2pkh']
    && $assemblyM06->derivePublic($testnet, 'p2pkh', 'fixture-key', [0, 7]) === $v1Outputs['testnet/p2pkh']
);
foreach (['p2sh-p2wpkh', 'p2wpkh'] as $excludedPolicy) {
    $domainFails('area1', "1a-m06-rejects-$excludedPolicy", 'UNSUPPORTED_INTENT',
        static fn () => $assemblyM06->derivePublic($mainnet, $excludedPolicy, 'fixture-key', [0, 7]));
    $rejects('area1', "1a-m06-select-rejects-$excludedPolicy", 'unsupported-intent',
        static fn () => $assemblyM06->select($mainnet, $excludedPolicy));
}

// 1.2 Distinguishing control (a): Shipped boundary rejects signet, external files/JSON/YAML, and caller flows.
foreach ([
    'signet-revision' => 'signet',
    'file-uri-revision' => 'file:///etc/paycrypto/catalogue.json',
    'json-payload-revision' => '{"id":"custom"}',
    'yaml-path-revision' => 'catalogue.yaml',
] as $label => $badRevision) {
    $rejects('area1', "1a-shipped-rejects-$label", 'unknown-shipped-revision',
        static fn () => ShippedAssemblyFactory::build($badRevision));
}
foreach ([
    'json-string' => '{"flows":[]}',
    'yaml-string' => "flows:\n  - id: custom\n",
    'file-path' => '/tmp/external-catalogue.php',
    'caller-array' => $v1Source,
] as $label => $externalInput) {
    $rejects('area1', "1a-shipped-rejects-external-$label", 'external-loader-disallowed',
        static fn () => ShippedAssemblyFactory::rejectExternalCatalogue($externalInput));
}
$domainFails('area1', '1a-shipped-derive-rejects-signet', 'UNSUPPORTED_INTENT',
    static fn () => $assemblyV1->derivePublic($signet, 'p2pkh', 'fixture-key', [0, 7]));
$rejects('area1', '1a-shipped-select-rejects-signet', 'missing-network-definition',
    static fn () => $assemblyV1->select($signet, 'p2pkh'));

// 1.3 Distinguishing control (b): Revision v1 vs v2 rebuild leaves v1 completely unaffected.
$v1InspectBeforeV2 = $assemblyV1->inspect();
$v1DigestBeforeV2 = $assemblyV1->catalogueDigest;
$assemblyV2 = ShippedAssemblyFactory::build(ShippedCatalogues::REVISION_M07_V2);
$v2Inspect = $assemblyV2->inspect();

$v1KeyhashPaths = array_map(static fn (array $n): array => $n['at'], $v1Inspect['routes']['mainnet/p2pkh']['nodes']);
$v2KeyhashPaths = array_map(static fn (array $n): array => $n['at'], $v2Inspect['routes']['mainnet/p2pkh']['nodes']);

$check('area1', '1a-v2-distinct-revision-and-digest-leaves-v1-intact',
    $assemblyV1->revisionId === ShippedCatalogues::REVISION_M07_V1
    && $assemblyV2->revisionId === ShippedCatalogues::REVISION_M07_V2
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

// 1.4 Distinguishing control (c): Qualification/audit boundary admits test-only signet & contract-boundary
// test doubles through the EXACT SAME C2 + C3/C4 + 5B validator (and rejects invalid wiring/doubles!).
$signetCat = QualificationCatalogue::withSignetProfile();
$signetAssembly = AuditAssemblyFactory::build($signetCat);
$check('area1', '1a-audit-signet-boundary-metadata',
    $signetAssembly->boundaryKind === 'qualification-audit'
    && $signetAssembly->revisionId === null
    && count($signetAssembly->supportedRoutes) === 9
    && $signetAssembly->catalogueDigest === $assemblyV1->catalogueDigest
);

// Verify Signet reuses testnet encoding bytes under distinct 'signet' network identity across all 3 policies.
foreach (['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'] as $policy) {
    $sigLog = new AuditExecutionLog();
    $sigRes = $signetAssembly->derivePublic($signet, $policy, 'fixture-key', [0, 7], $sigLog);
    $testRes = $signetAssembly->derivePublic($testnet, $policy, 'fixture-key', [0, 7]);
    $check('area1', "1a-audit-signet-reuses-testnet-encoding-$policy",
        $sigRes['network'] === 'signet'
        && $testRes['network'] === 'testnet'
        && $sigRes['address'] === $testRes['address']
        && $sigLog->boundNetworks === ['signet']
    );
}

// Invalid wiring mutation on Signet MUST still be rejected by C3/C4 BoundedLineageChecker!
$badSignetRoleSwap = ShippedCatalogues::c4BitcoinDeclarationsV1();
$badSignetRoleSwap[2]['steps'][0]['parameters'][0]['version']['field'] = 'p2shVersion';
$rejects('area1', '1a-audit-signet-rejects-role-swap-mutation', 'parameter-role-mismatch',
    static fn () => AuditAssemblyFactory::build(QualificationCatalogue::withSignetProfile($badSignetRoleSwap)));

$badSignetDropSha = ShippedCatalogues::c4BitcoinDeclarationsV1();
$badSignetDropSha[0]['steps'] = [[
    'id' => 'ripe',
    'capability' => 'ripemd160',
    'inputs' => [['bytes' => ['input' => 'bytes']]],
    'parameters' => [],
]];
$rejects('area1', '1a-audit-signet-rejects-broken-hash160-lineage', 'invalid-hash160-lineage',
    static fn () => AuditAssemblyFactory::build(QualificationCatalogue::withSignetProfile($badSignetDropSha)));

// Auditor contract-boundary test-double substitution through the exact same verified assembly.
$b58Calls = 0;
$b58Double = new CapabilityDouble(
    'base58check-encode',
    'auditor-base58-double',
    static function (array $ctx) use (&$b58Calls): string {
        ++$b58Calls;
        return 'DOUBLE-B58[' . $ctx['network'] . ':' . $ctx['policy'] . ':' . $ctx['state']['payload'] . ']';
    }
);
$bech32Double = new CapabilityDouble(
    'segwit-v0-keyhash-encode',
    'auditor-segwit-double',
    static fn (array $ctx): string => 'DOUBLE-BECH32[' . $ctx['network'] . ':' . (string) $ctx['projectedParam'] . ':' . $ctx['state']['keyHash'] . ']'
);
$doubleAssembly = AuditAssemblyFactory::build($signetCat, [$b58Double, $bech32Double]);

$doubleLog1 = new AuditExecutionLog();
$doubleResP2pkh = $doubleAssembly->derivePublic($signet, 'p2pkh', 'fixture-key', [0, 7], $doubleLog1);
$doubleLog2 = new AuditExecutionLog();
$doubleResP2wpkh = $doubleAssembly->derivePublic($mainnet, 'p2wpkh', 'fixture-key', [0, 7], $doubleLog2);
$check('area1', '1a-audit-contract-boundary-doubles-execute-through-verified-plan',
    $b58Calls === 1
    && str_starts_with($doubleResP2pkh['address'], 'DOUBLE-B58[signet:p2pkh:6f:')
    && $doubleLog1->doubleCalls === [['capability' => 'base58check-encode', 'label' => 'auditor-base58-double', 'at' => ['encode', 'encode']]]
    && str_starts_with($doubleResP2wpkh['address'], 'DOUBLE-BECH32[mainnet:bc:')
    && $doubleLog2->doubleCalls === [['capability' => 'segwit-v0-keyhash-encode', 'label' => 'auditor-segwit-double', 'at' => ['encode', 'encode']]]
    && $doubleAssembly->inspect()['capabilityDoubles'] === [
        'base58check-encode' => 'auditor-base58-double',
        'segwit-v0-keyhash-encode' => 'auditor-segwit-double',
    ]
);

// Bad test doubles: unknown capability, duplicate double, invalid shape, runtime contract breach, and broken wiring (0 double calls!).
$rejects('area1', '1a-audit-rejects-unknown-capability-double', 'unknown-capability-double',
    static fn () => new CapabilityDouble('arbitrary-uncontracted-op', 'bad', static fn (): string => 'x'));
$rejects('area1', '1a-audit-rejects-duplicate-capability-double', 'duplicate-capability-double',
    static fn () => AuditAssemblyFactory::build($signetCat, [$b58Double, $b58Double]));
$rejects('area1', '1a-audit-rejects-non-double-entry', 'invalid-capability-double',
    static fn () => AuditAssemblyFactory::build($signetCat, ['not-a-double']));

$brokenReturnDouble = new CapabilityDouble('base58check-encode', 'empty-return-double', static fn (): string => '');
$brokenDoubleAssembly = AuditAssemblyFactory::build($signetCat, [$brokenReturnDouble]);
$domainFails('area1', '1a-audit-bad-double-return-normalized-to-provider-failure', 'PROVIDER_FAILURE',
    static fn () => $brokenDoubleAssembly->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]));

$uninvokedCount = 0;
$neverInvokedDouble = new CapabilityDouble('base58check-encode', 'never-invoked', static function () use (&$uninvokedCount): string {
    ++$uninvokedCount;
    return 'should-not-run';
});
$rejects('area1', '1a-audit-bad-wiring-with-valid-double-aborts-before-invocation', 'parameter-role-mismatch',
    static fn () => AuditAssemblyFactory::build(QualificationCatalogue::withSignetProfile($badSignetRoleSwap), [$neverInvokedDouble]));
$check('area1', '1a-audit-double-zero-invocations-on-setup-rejection', $uninvokedCount === 0);

// 1.5 Distinguishing control (d): Mutating caller-held arrays, PHP reference aliases, and inspection views has zero effect.
$aliasedStepId = 'sha';
$aliasedTerminal = 'p2pkh-address';
$callerSource = ShippedCatalogues::c4BitcoinDeclarationsV1();
$callerSource[0]['steps'][0]['id'] =& $aliasedStepId;
$callerTable = [
    'mainnet/p2pkh' => [
        'network' => 'mainnet',
        'policy' => 'p2pkh',
        'set' => 'caller_detached',
        'root' => 'public-address',
        'targets' => [['at' => ['encode'], 'composition' => &$aliasedTerminal]],
    ],
];
$callerCat = QualificationCatalogue::fromInMemory('caller-alias-test', $callerSource, $shippedDefs, $callerTable);
$callerAssembly = AuditAssemblyFactory::build($callerCat);
$callerDigestBefore = $callerAssembly->catalogueDigest;
$callerResultBefore = $callerAssembly->derivePublic($mainnet, 'p2pkh', 'fixture-key', [0, 7]);

// Mutate caller-held arrays AND PHP reference aliases after assembly construction!
$aliasedStepId = 'tamperedStep';
$aliasedTerminal = 'native-witness-address';
$callerSource[0]['id'] = 'hacked';
$callerTable['mainnet/p2pkh']['root'] = 'hacked';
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

// 1.7 Candidate 1C (HardcodedClosedAssembly) concrete counterexamples: fails CP-11 Signet & test-double verification.
$domainFails('area1', '1c-hardcoded-closed-cannot-admit-test-only-signet', 'UNSUPPORTED_INTENT',
    static fn () => $hardcoded1C->derivePublic($signet, 'p2pkh', 'fixture-key', [0, 7]));
$check('area1', '1c-hardcoded-closed-lacks-qualification-and-double-boundaries',
    $hardcoded1C->supportsQualificationProfile('signet') === false
    && $hardcoded1C->supportsCapabilityDoubleSubstitution() === false
);

// =========================================================================
// AREA 2 — Catalogue Selection Paired with Validated ImmutableNetworkDefinition
//          (2A vs 2B vs 2C)
// =========================================================================

$selector2A = PairedCatalogueSelector::create($shippedDefs, $v1RouteTable);

// 2.1 Ordinary case: all 6 valid pairs resolve atomically and integrate directly with C4's 5B verifier & Runtime!
$c4RouteSpecs = [];
foreach ($v1RouteTable as $row) {
    $c4RouteSpecs[] = [$row['root'], $row['targets'], $row['network'], $row['policy']];
}
$publicDescFrom2A = $selector2A->toPublicEntryDescriptor();
$c4VerifiedFrom2A = verifyCompleteAssembly($v1Source, $c4RouteSpecs, $publicDescFrom2A, receivingEntryDescriptor(true));
$c4Networks = ['mainnet' => $mainnet, 'testnet' => $testnet];

foreach (['mainnet' => $mainnet, 'testnet' => $testnet] as $netId => $netDef) {
    foreach ($expectedTerminals as $policy => $terminal) {
        $selObj = $selector2A->select($netDef, $policy);
        $selId = $selector2A->selectById($netId, $policy);
        $selSym = $selector2A->selectWithSymbolicRow($netId, $policy, $netDef);

        $c4Runtime = new C4Runtime($c4VerifiedFrom2A, $c4Networks, []);
        $c4Res = $c4Runtime->derivePublic($selObj->network, $selObj->policy, 'fixture-key', [0, 7]);

        $check('area2', "2a-paired-selection-and-c4-5b-integration-$netId-$policy",
            $selObj->network->semanticallyEquals($netDef)
            && $selObj->policy === $policy
            && $selObj->root === 'public-address'
            && $selObj->targets === [['at' => ['encode'], 'composition' => $terminal]]
            && $selObj->routeKey === "$netId/$policy"
            && $selId->routeKey === $selObj->routeKey
            && $selSym->routeKey === $selObj->routeKey
            && $c4Res['network'] === $netId
            && $c4Res['policy'] === $policy
            && $c4Runtime->boundRouteNetworks === [$netId]
        );
    }
}

// 2.2 Reordered-but-equivalent ImmutableNetworkDefinition MUST SUCCEED under value-based equivalence!
$reorderedMainnetEntries = array_reverse(ShippedCatalogues::mainnetEntries());
foreach ($reorderedMainnetEntries as &$pair) {
    if ($pair[0] === 'publicVersions') {
        $pair[1] = array_reverse($pair[1]);
    }
}
unset($pair);
$reorderedMainnet = Network::fromEntries($reorderedMainnetEntries);
$reorderedSel1 = $selector2A->select($reorderedMainnet, 'p2pkh');
$reorderedSel2 = $selector2A->selectWithSymbolicRow('mainnet', 'p2pkh', $reorderedMainnet);
$check('area2', '2a-reordered-equivalent-definition-succeeds',
    $reorderedSel1->network->semanticallyEquals($mainnet)
    && $reorderedSel2->network->semanticallyEquals($mainnet)
    && $reorderedSel1->routeKey === 'mainnet/p2pkh'
);

// 2.3 Distinguishing controls for 2A explicit machine-readable rejections.
// (a) Missing network definition.
$rejects('area2', '2a-rejects-missing-network-by-object', 'missing-network-definition',
    static fn () => $selector2A->select($signet, 'p2pkh'));
$rejects('area2', '2a-rejects-missing-network-by-id', 'missing-network-definition',
    static fn () => $selector2A->selectById('signet', 'p2pkh'));
$rejects('area2', '2a-rejects-missing-network-symbolic-row', 'missing-network-definition',
    static fn () => $selector2A->selectWithSymbolicRow('signet', 'p2pkh', $signet));

// (b) Mainnet/testnet swap on same policy.
$rejects('area2', '2a-rejects-mainnet-testnet-swap-p2pkh', 'swapped-network-definition',
    static fn () => $selector2A->selectWithSymbolicRow('mainnet', 'p2pkh', $testnet));
$rejects('area2', '2a-rejects-testnet-mainnet-swap-p2wpkh', 'swapped-network-definition',
    static fn () => $selector2A->selectWithSymbolicRow('testnet', 'p2wpkh', $mainnet));

// (c) Same-identifier tampered parameters (test ALL 4 fields individually: p2pkhVersion, p2shVersion, segwitHrp, publicVersions).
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
    $rejects('area2', "2a-select-rejects-same-id-tampered-$field", 'network-definition-mismatch',
        static fn () => $selector2A->select($tampered, 'p2pkh'));
    $rejects('area2', "2a-symbolic-row-rejects-same-id-tampered-$field", 'network-definition-mismatch',
        static fn () => $selector2A->selectWithSymbolicRow('mainnet', 'p2pkh', $tampered));
}

// (d) Unknown policy.
foreach (['p2tr', 'P2PKH', 'unknown-policy'] as $badPolicy) {
    $rejects('area2', "2a-rejects-unknown-policy-$badPolicy", 'unsupported-intent',
        static fn () => $selector2A->select($mainnet, $badPolicy));
}

// (e) Empty / non-string symbolic network and non-string policy (including weak-mode F3 caller!).
$stringableMainnet = new class implements \Stringable {
    public function __toString(): string { return 'mainnet'; }
};
$stringablePolicy = new class implements \Stringable {
    public function __toString(): string { return 'p2pkh'; }
};
/** @var \Closure(PairedCatalogueSelector, string, mixed, mixed, mixed=): mixed $weakSelect */
$weakSelect = eval(<<<'PHP'
    declare(strict_types=0);
    namespace M05C5Lab;
    return static function (PairedCatalogueSelector $s, string $mode, mixed $a, mixed $b, mixed $c = null): mixed {
        return match ($mode) {
            'select' => $s->select($a, $b),
            'byId' => $s->selectById($a, $b),
            'symbolic' => $s->selectWithSymbolicRow($a, $b, $c),
        };
    };
    PHP);

foreach ([
    'empty-string' => '',
    'bool-true' => true,
    'int-42' => 42,
    'null' => null,
    'stringable' => $stringableMainnet,
] as $label => $badNet) {
    $rejects('area2', "2a-byId-rejects-$label-symbolic-network", 'invalid-definition',
        static fn () => $weakSelect($selector2A, 'byId', $badNet, 'p2pkh'));
    $rejects('area2', "2a-symbolic-row-rejects-$label-symbolic-network", 'invalid-definition',
        static fn () => $weakSelect($selector2A, 'symbolic', $badNet, 'p2pkh', $mainnet));
    $rejects('area2', "2a-select-rejects-$label-non-definition", 'invalid-definition',
        static fn () => $weakSelect($selector2A, 'select', $badNet, 'p2pkh'));
}
foreach (['empty-policy' => '', 'bool-policy' => true, 'int-policy' => 7, 'stringable-policy' => $stringablePolicy] as $label => $badPol) {
    $rejects('area2', "2a-select-rejects-$label", 'invalid-definition',
        static fn () => $weakSelect($selector2A, 'select', $mainnet, $badPol));
}

// 2.4 Candidate 2B (SplitSymbolicSelector) distinguishing counterexamples.
$selector2B = new SplitSymbolicSelector($v1RouteTable);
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

// 2.5 Candidate 2C (PrefixInferredSelector) distinguishing counterexamples (M02 O02 / O05).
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
// Signet shares identical version bytes (tpub/upub/vpub -> 043587cf/044a5262/045f1cf6) with testnet!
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
    && $wrongIntentInferred['policy'] === 'p2pkh' // caller intended p2wpkh, 2C silently routed to p2pkh!
);

// =========================================================================
// AREA 3 — Auditor Source Recovery for Admitted Declarations (3A vs 3B vs 3C)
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

// 3.2 Canonical digest vs exact-order digest analysis (C2 equivalence rules).
// (a) Reordering composition outputs on `pair` preserves C2 equivalence -> same canonical digest, different exact digest!
$reorderedOutputs = $selectedFlows;
$reorderedOutputs[$pairIdx]['outputs'] = array_reverse($reorderedOutputs[$pairIdx]['outputs']);
$check('area3', '3a-canonical-digest-normalizes-c2-equivalent-outputs-reordering',
    canonicalCatalogueDigest($selectedFlows, true) === canonicalCatalogueDigest($reorderedOutputs, true)
    && canonicalCatalogueDigest($selectedFlows, false) !== canonicalCatalogueDigest($reorderedOutputs, false)
);

// (b) Reordering step inputs on `derive` (`[path, parent]` vs `[parent, path]`) preserves C2 equivalence.
$reorderedInputs = $v1Source;
$reorderedInputs[1]['steps'][1]['inputs'] = array_reverse($reorderedInputs[1]['steps'][1]['inputs']);
$check('area3', '3a-canonical-digest-normalizes-c2-equivalent-step-inputs-reordering',
    canonicalCatalogueDigest($v1Source, true) === canonicalCatalogueDigest($reorderedInputs, true)
    && canonicalCatalogueDigest($v1Source, false) !== canonicalCatalogueDigest($reorderedInputs, false)
);

// (c) Reordering catalogue entries preserves C2 equivalence under canonical digest, differs under exact digest.
$reorderedCatalogue = array_reverse($v1Source);
$check('area3', '3a-canonical-digest-normalizes-catalogue-entry-order',
    canonicalCatalogueDigest($v1Source, true) === canonicalCatalogueDigest($reorderedCatalogue, true)
    && canonicalCatalogueDigest($v1Source, false) !== canonicalCatalogueDigest($reorderedCatalogue, false)
);

// (d) Reordering steps is NON-EQUIVALENT in C2 (execution order) -> changes BOTH canonical and exact digests!
$reorderedPairSteps = $selectedFlows;
$reorderedPairSteps[$pairIdx]['steps'] = array_reverse($reorderedPairSteps[$pairIdx]['steps']);
$reorderedHashSteps = $v1Source;
$reorderedHashSteps[0]['steps'] = array_reverse($reorderedHashSteps[0]['steps']);
$check('area3', '3a-canonical-digest-sensitive-to-step-execution-order',
    canonicalCatalogueDigest($selectedFlows, true) !== canonicalCatalogueDigest($reorderedPairSteps, true)
    && canonicalCatalogueDigest($selectedFlows, false) !== canonicalCatalogueDigest($reorderedPairSteps, false)
    && canonicalCatalogueDigest($v1Source, true) !== canonicalCatalogueDigest($reorderedHashSteps, true)
);

// 3.3 Shipped source recovery across all 6 routes on both v1 and v2.
foreach ([$assemblyV1, $assemblyV2] as $shippedAsm) {
    foreach ($shippedAsm->supportedRoutes as $routeKey) {
        $report = SourceRecovery::recoverShipped($shippedAsm, $routeKey);
        $prov = $shippedAsm->provenanceForRoute($routeKey);
        $check('area3', "3a-shipped-recovery-{$shippedAsm->revisionId}-$routeKey",
            $prov instanceof PlanProvenance
            && $report->catalogueDigest === $shippedAsm->catalogueDigest
            && $report->revisionId === $shippedAsm->revisionId
            && $report->occurrenceCompositionMap === $prov->occurrenceCompositionMap
            && $report->replayedNodeCount > 0
        );
    }
}

// 3.4 Tampering & mutation checks on SourceRecovery::verifyRecoveredSource().
$mainnetP2pkhRecord = $assemblyV1->admittedPlanRecord('mainnet/p2pkh');
$mainnetP2pkhTargets = $assemblyV1->selectionForRoute('mainnet/p2pkh')->targets;

// (a) Step order change.
$rejects('area3', '3a-verify-rejects-pair-step-order-mutation', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($recPairOrig, $reorderedPairSteps, $pairTargets));
$rejects('area3', '3a-verify-rejects-hash160-step-order-mutation', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($mainnetP2pkhRecord, $reorderedHashSteps, $mainnetP2pkhTargets));

// (b) Composition rename (`finish` -> `finish-copy`).
$rejects('area3', '3a-verify-rejects-composition-rename-finish-copy', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($recPairOrig, $alternateFlows, $pairTargets));

// (c) Swapping a binding.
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

// (d) Changing an intent target.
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

// (e) Substituting an unrelated source.
$v2Source = ShippedCatalogues::sourceForRevision(ShippedCatalogues::REVISION_M07_V2);
$rejects('area3', '3a-verify-rejects-unrelated-v2-source-for-v1-plan', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($mainnetP2pkhRecord, $v2Source, $mainnetP2pkhTargets));
$rejects('area3', '3a-verify-rejects-unrelated-selected-source-for-v1-plan', 'source-digest-mismatch',
    static fn () => SourceRecovery::verifyRecoveredSource($mainnetP2pkhRecord, $selectedFlows, $mainnetP2pkhTargets));

// (f) Tampered admitted plan control (same provenance digest, altered capability node in admitted record).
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

// 3.5 Dynamic in-memory source test + opt-in AuditSourceCapture + mutation isolation.
// Build a fresh synthetic declaration in memory (not present in any shipped registry).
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
// Mutate caller's original dynamic array immediately after admission.
$dynamicSource[0]['id'] = 'mutated-by-caller';

$dynReport = SourceRecovery::recoverFromCapture($dynRecord, $dynamicTargets, $capture);
$recoveredCopy = $dynReport->source();
$exportedFromCapture = $capture->exportForDigest($dynRecord->provenance->catalogueDigest);

// Mutate BOTH the recovered copy from report AND the array returned by AuditSourceCapture!
$recoveredCopy[0]['id'] = 'mutated-by-auditor-report';
$exportedFromCapture[3]['steps'][0]['id'] = 'mutated-by-auditor-capture';

// Re-run full recovery from capture AFTER auditor mutations to prove both capture and admitted plan stay untouched!
$dynReportAfterMutation = SourceRecovery::recoverFromCapture($dynRecord, $dynamicTargets, $capture);
$check('area3', '3a-dynamic-in-memory-capture-recovery-and-mutation-isolation',
    $dynRecord->provenance->revisionId === null
    && $capture->hasDigest($dynRecord->provenance->catalogueDigest)
    && $dynReport->catalogueDigest === $dynRecord->provenance->catalogueDigest
    && $dynReportAfterMutation->catalogueDigest === $dynRecord->provenance->catalogueDigest
    && $dynReportAfterMutation->source()[0]['id'] === 'dyn-leaf-alpha'
    && $dynReportAfterMutation->source()[3]['steps'][0]['id'] === 'firstBranch'
    && $dynRecord->provenance->compositionAt(['firstBranch']) === 'dyn-slot'
    && $dynRecord->provenance->compositionAt(['secondBranch', 'choose']) === 'dyn-leaf-beta'
);

// Also test dynamic C4-shaped assembly recovery via AuditAssemblyFactory + AuditSourceCapture.
$dynC4Source = ShippedCatalogues::c4BitcoinDeclarationsV1();
$dynC4Source[0]['id'] = 'dyn-hash160';
$dynC4Source[1]['steps'][2]['composition'] = 'dyn-hash160';
$dynC4Source[3]['steps'][1]['composition'] = 'dyn-hash160';
$dynC4Capture = new AuditSourceCapture();
$dynC4Cat = QualificationCatalogue::fromInMemory('dyn-c4-audit', $dynC4Source, $shippedDefs, $v1RouteTable);
$dynC4Assembly = AuditAssemblyFactory::build($dynC4Cat, [], $dynC4Capture);
$dynC4Rec = $dynC4Assembly->admittedPlanRecord('mainnet/p2pkh');
$dynC4Report = SourceRecovery::recoverFromCapture($dynC4Rec, $dynC4Assembly->selectionForRoute('mainnet/p2pkh')->targets, $dynC4Capture);
$check('area3', '3a-dynamic-c4-assembly-capture-and-full-replay',
    $dynC4Rec->provenance->revisionId === null
    && $dynC4Rec->provenance->compositionAt(['keyhash']) === 'dyn-hash160'
    && $dynC4Report->catalogueDigest === $dynC4Assembly->catalogueDigest
    && $dynC4Report->replayedNodeCount === 7
);

// 3.6 Candidate 3B (shared detached catalogue snapshot on assembly) functional check.
$asm3B = buildVerifiedAssemblyData($v1Source, $shippedDefs, $v1RouteTable, '3B', ShippedCatalogues::REVISION_M07_V1);
$check('area3', '3b-shared-snapshot-retained-on-assembly',
    isset($asm3B['retainedSourceSnapshot'])
    && count($asm3B['retainedSourceSnapshot']) === count($v1Source)
    && canonicalCatalogueDigest($asm3B['retainedSourceSnapshot']) === $asm3B['catalogueDigest']
);

// 3.7 Candidate 3C (digest-only provenance without occurrenceCompositionMap and without dynamic capture) counterexamples.
$asm3C = buildVerifiedAssemblyData($v1Source, $shippedDefs, $v1RouteTable, '3C', ShippedCatalogues::REVISION_M07_V1);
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
// AREA 3 — 200-Sample Interleaved Setup Budget Benchmark
//          (matching probe-c4-prelude-receiving.php methodology)
// =========================================================================

$c4ReceivingDesc = receivingEntryDescriptor(true);
$c4PublicDescBaseline = $selector2A->toPublicEntryDescriptor();

$benchModes = [
    'c4-baseline' => static fn (): array => verifyCompleteAssembly(
        $v1Source,
        $c4RouteSpecs,
        $c4PublicDescBaseline,
        $c4ReceivingDesc,
    ),
    'c5-3a-provenance' => static fn (): array => buildVerifiedAssemblyData(
        $v1Source,
        ShippedCatalogues::shippedNetworkDefinitions(),
        $v1RouteTable,
        '3A',
        ShippedCatalogues::REVISION_M07_V1,
    ),
    'c5-3b-shared-snapshot' => static fn (): array => buildVerifiedAssemblyData(
        $v1Source,
        ShippedCatalogues::shippedNetworkDefinitions(),
        $v1RouteTable,
        '3B',
        ShippedCatalogues::REVISION_M07_V1,
    ),
    'c5-3c-digest-only' => static fn (): array => buildVerifiedAssemblyData(
        $v1Source,
        ShippedCatalogues::shippedNetworkDefinitions(),
        $v1RouteTable,
        '3C',
        ShippedCatalogues::REVISION_M07_V1,
    ),
];

$stats = [];
$times = [];
foreach ($benchModes as $name => $build) {
    // Warmup once per mode so static caches and class loading are outside measurement.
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

$check('benchmark', 'c4-baseline-within-strict-2ms-128KiB',
    !$stats['c4-baseline']['over_2ms'] && !$stats['c4-baseline']['over_128KiB']);
$check('benchmark', 'c5-3a-provenance-within-strict-2ms-128KiB',
    !$stats['c5-3a-provenance']['over_2ms'] && !$stats['c5-3a-provenance']['over_128KiB']);
$check('benchmark', 'c5-3b-retains-more-heap-than-c5-3a',
    $stats['c5-3b-shared-snapshot']['retained_B'] > $stats['c5-3a-provenance']['retained_B']);

echo json_encode([
    'php' => PHP_VERSION,
    'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
    'probe' => 'c5-slice1-ownership-recovery',
    'checks_passed' => count($passed),
    'checks_by_area' => $counts,
    'area1_summary' => [
        'v1_revision' => $assemblyV1->revisionId,
        'v1_digest' => $assemblyV1->catalogueDigest,
        'v2_revision' => $assemblyV2->revisionId,
        'v2_digest' => $assemblyV2->catalogueDigest,
        'v1_expanded_nodes' => $totalV1Nodes,
        'm06_routes' => $assemblyM06->supportedRoutes,
        'signet_qualification_routes' => count($signetAssembly->supportedRoutes),
    ],
    'area2_summary' => [
        'shipped_paired_routes' => count($selector2A->allSelections()),
        'tampered_fields_tested' => array_keys($tamperCases),
        'c4_5b_verified_routes' => count($c4VerifiedFrom2A['routes']),
    ],
    'area3_summary' => [
        'finish_vs_finish_copy_expanded_equal' => planShapeEqual($recPairOrig->plan, $recPairAlt->plan),
        'finish_occurrence_right' => $recPairOrig->provenance->compositionAt(['right']),
        'finish_copy_occurrence_right' => $recPairAlt->provenance->compositionAt(['right']),
        'dynamic_capture_digest' => $dynRecord->provenance->catalogueDigest,
    ],
    'setup_200_samples' => $stats,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
