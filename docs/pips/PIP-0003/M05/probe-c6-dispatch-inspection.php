<?php
declare(strict_types=1);

namespace M05C6Lab;

use M05C2Lab\ProbeCapabilityNode;
use M05C2Lab\ProbeOutputOrigin;
use M05C2Lab\ProbeRootInput;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C5Lab\AuditExecutionLog;
use M05C5Lab\CapabilityDouble;
use M05C5Lab\NetworkDefinitions;
use M05C5Lab\PlanProvenance;
use M05C5Lab\ProviderWiring;
use M05C5Lab\QualificationCatalogue;
use M05C5Lab\ShippedCatalogues;
use function M05C5Lab\defaultM06ProviderEntries;
use function M05C5Lab\defaultProviderEntries;

require_once __DIR__ . '/c6-lab/runtime-dispatch-models.php';

// Offline M05/C6 verification probe 1 (consolidated post-agreement):
//   - Area 1: Bound assembly (agreed default 1A + 1B/1B-Compact/1C comparative controls), pure connection-driven
//             dataflow, CP-1 lowering-drift counter-proof, C2 replay, Signet & C1 fitness
//   - Area 2: Single-source-of-truth inspection (2A readonly DTOs agreed winner vs 2B detached arrays),
//             CP-2A detachment/immutability counter-proof, and zero-leak auditability
//   - Area 3: Failure taxonomy (3.1A vs 3.1B, 3.2A vs 3.2B + CP-2, 3.3A vs 3.3B + CP-3), full-stage abort matrix
//             across all 3 policies, CP-5 78-byte M02 O02/O06 precedence regressions, and CP-4
//             #[\SensitiveParameter] stack-trace + raw getTrace()[*]['args'] redaction under zend.exception_ignore_args=0
//   - Benchmarks: 10,000-op runtime derivePublic() (1A vs 1B vs 1C per policy)
//                 + 1,000-op inspect() & inspectRoute() (2A vs 2B)

$counts = [
    'area1_dispatch' => 0,
    'area2_inspection' => 0,
    'area3_failures' => 0,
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

$rejectsC6 = static function (
    string $area,
    string $label,
    C6FailureReason $expectedReason,
    callable $fn,
    ?string $expectedSetupDetail = null,
) use ($check): C6PrimitivesException {
    try {
        $fn();
    } catch (C6PrimitivesException $e) {
        if ($e->reason !== $expectedReason) {
            throw new \LogicException(
                "[$area] $label expected reason '{$expectedReason->value}', got '{$e->reason->value}' (setupDetail=" . var_export($e->setupDetail, true) . ')'
            );
        }
        if ($e->getMessage() !== $expectedReason->value || $e->getCode() !== 0 || $e->getPrevious() !== null) {
            throw new \LogicException("[$area] $label violated fixed safe exception contract");
        }
        if ($expectedSetupDetail !== null && $e->setupDetail !== $expectedSetupDetail) {
            throw new \LogicException("[$area] $label expected setupDetail '$expectedSetupDetail', got " . var_export($e->setupDetail, true));
        }
        if ($expectedReason !== C6FailureReason::INVALID_DEFINITION && $e->setupDetail !== null) {
            throw new \LogicException("[$area] $label leaked non-null setupDetail on runtime failure");
        }
        $check($area, $label, true);
        return $e;
    }
    throw new \LogicException("[$area] $label unexpectedly succeeded (expected '{$expectedReason->value}')");
};

$shippedDefs = NetworkDefinitions::shipped();
$mainnet = $shippedDefs->get('mainnet');
$testnet = $shippedDefs->get('testnet');
$signet = Network::fromEntries(QualificationCatalogue::signetEntries());
$syntheticNet = Network::fromEntries(QualificationCatalogue::syntheticNetworkEntries());

$c6ProviderEntriesM07 = static fn (array $overrides = []): array => defaultProviderEntries(
    $overrides + [
        'sha256' => new LabC6Sha256Provider(),
        'ripemd160' => new LabC6Ripemd160Provider(),
        'hmac-sha512' => new LabC6HmacSha512Provider(),
        'public-point-operations' => new LabC6PublicPointOperationsProvider(),
        'base58check' => new LabC6Base58CheckProvider(),
        'segwit-v0-keyhash-encoder' => new LabC6SegwitV0EncoderProvider(),
    ]
);
$c6ProviderEntriesM06 = static fn (array $overrides = []): array => defaultM06ProviderEntries(
    $overrides + [
        'sha256' => new LabC6Sha256Provider(),
        'ripemd160' => new LabC6Ripemd160Provider(),
        'hmac-sha512' => new LabC6HmacSha512Provider(),
        'public-point-operations' => new LabC6PublicPointOperationsProvider(),
        'base58check' => new LabC6Base58CheckProvider(),
    ]
);

$wiringM07 = ProviderWiring::forM07($c6ProviderEntriesM07());
$wiringM06 = ProviderWiring::forM06P2pkh($c6ProviderEntriesM06());

// =========================================================================
// AREA 1 — Bound Assembly, Pure Connection-Driven Dataflow, 1A/1B/1C Parity,
//          C2 Replay, Signet & C1 Independent-Flow Fitness
// =========================================================================

// 1.0 Agreed default execution mode is 1A everywhere (with 0 B extra compiled AST in BoundRoutePlan).
$defaultShippedM07 = ShippedAssemblyV6::buildShipped($wiringM07);
$defaultShippedM06 = ShippedAssemblyV6::buildM06P2pkh($wiringM06);
$check('area1_dispatch', '1.0-default-execution-mode-is-1A',
    $defaultShippedM07->executionMode === '1A'
    && $defaultShippedM06->executionMode === '1A'
);

$m07ByMode = [
    '1A' => $defaultShippedM07,
    '1B' => ShippedAssemblyV6::buildShipped($wiringM07, '1B'),
    '1C' => ShippedAssemblyV6::buildShipped($wiringM07, '1C'),
];
$m06ByMode = [
    '1A' => $defaultShippedM06,
    '1B' => ShippedAssemblyV6::buildM06P2pkh($wiringM06, '1B'),
    '1C' => ShippedAssemblyV6::buildM06P2pkh($wiringM06, '1C'),
];

$expectedTracesByPolicy = [
    'p2pkh' => [
        'raw-public-request-admission',
        'extended-public-key-admission',
        'ckd-public-path',
        'sha256',
        'ripemd160',
        'p2pkh-payload',
        'base58check-encode',
        'public-address-result',
    ],
    'p2sh-p2wpkh' => [
        'raw-public-request-admission',
        'extended-public-key-admission',
        'ckd-public-path',
        'sha256',
        'ripemd160',
        'witness-v0-keyhash-script',
        'sha256',
        'ripemd160',
        'p2sh-payload',
        'base58check-encode',
        'public-address-result',
    ],
    'p2wpkh' => [
        'raw-public-request-admission',
        'extended-public-key-admission',
        'ckd-public-path',
        'sha256',
        'ripemd160',
        'segwit-v0-keyhash-encode',
        'public-address-result',
    ],
];

// 1.1 Exact parity across 1A, 1B, 1C on all 6 M07 routes (including real double hash160 in p2sh-p2wpkh).
foreach ([$mainnet, $testnet] as $net) {
    foreach (['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'] as $policy) {
        $results = [];
        $traces = [];
        foreach (['1A', '1B', '1C'] as $mode) {
            $log = new AuditExecutionLog();
            $res = $m07ByMode[$mode]->derivePublic('xpub-c6-parity-key', [0, 7], $net, $policy, $log);
            $results[$mode] = $res;
            $traces[$mode] = $log->trace;
        }
        $check('area1_dispatch', "1.1-m07-parity-{$net->identifier}-$policy",
            $results['1A']->address === $results['1B']->address
            && $results['1B']->address === $results['1C']->address
            && $results['1A']->network === $net->identifier
            && $results['1A']->policy === $policy
            && $results['1A']->relativePath === [0, 7]
            && $traces['1A'] === $expectedTracesByPolicy[$policy]
            && $traces['1B'] === $expectedTracesByPolicy[$policy]
            && $traces['1C'] === $expectedTracesByPolicy[$policy]
        );
    }
}

// Also verify distinct outputs across mainnet vs testnet and across policies!
$mP2pkh = $m07ByMode['1A']->derivePublic('xpub-c6-parity-key', [0, 7], $mainnet, 'p2pkh');
$tP2pkh = $m07ByMode['1A']->derivePublic('xpub-c6-parity-key', [0, 7], $testnet, 'p2pkh');
$mP2sh = $m07ByMode['1A']->derivePublic('xpub-c6-parity-key', [0, 7], $mainnet, 'p2sh-p2wpkh');
$mP2wpkh = $m07ByMode['1A']->derivePublic('xpub-c6-parity-key', [0, 7], $mainnet, 'p2wpkh');
$check('area1_dispatch', '1.1-distinct-addresses-by-network-and-policy',
    str_starts_with($mP2pkh->address, 'b58:00')
    && str_starts_with($tP2pkh->address, 'b58:6f')
    && str_starts_with($mP2sh->address, 'b58:05')
    && str_starts_with($mP2wpkh->address, 'bc1q')
    && $mP2pkh->address !== $tP2pkh->address
    && $mP2pkh->address !== $mP2sh->address
);

// 1.1b CP-1 Lowering-Drift Counter-Proof (1A single-source-of-truth vs corrupted lowered 1B-Compact tuple plan):
// Compile a fair compact tuple plan for mainnet/p2pkh, verify clean parity first, then inject a 1-field
// lowering bug swapping p2pkhVersion -> p2shVersion. Prove inspectRoute('mainnet/p2pkh') still reports
// p2pkhVersion and 1A emits b58:00 while corrupted lowered execution silently emits b58:05!
$p2pkhRecord = $m07ByMode['1A']->admittedPlanRecord('mainnet/p2pkh');
$compactClean = CompactSlotLoweringControl::compileTuplePlan(
    $p2pkhRecord->plan['nodes'],
    $p2pkhRecord->plan['outputs'],
);
$cp1Request = new C6AdmittedPublicRequest('mainnet', 'p2pkh', 'xpub-c6-parity-key', [0, 7]);
$compactCleanOut = CompactSlotLoweringControl::executeTuplePlan(
    $compactClean,
    false,
    ['request' => $cp1Request],
    ['network' => $mainnet],
    $wiringM07,
    $mainnet,
    'p2pkh',
    [],
    [0, 7],
);
$check('area1_dispatch', '1.1b-1b-compact-clean-matches-1A',
    ($compactCleanOut['result'] ?? null) instanceof C6PublicAddressResult
    && $compactCleanOut['result']->address === $mP2pkh->address
    && str_starts_with($compactCleanOut['result']->address, 'b58:00')
);

$compactCorrupted = $compactClean;
$swappedField = false;
foreach ($compactCorrupted['steps'] as $sIdx => $stepTuple) {
    if ($stepTuple[2] === 'p2pkh-payload') {
        foreach ($stepTuple[5] as $pIdx => $paramTuple) {
            if ($paramTuple[0] === 'version' && $paramTuple[3] === 'p2pkhVersion') {
                $compactCorrupted['steps'][$sIdx][5][$pIdx][3] = 'p2shVersion';
                $swappedField = true;
            }
        }
    }
}
$compactCorruptedOut = CompactSlotLoweringControl::executeTuplePlan(
    $compactCorrupted,
    false,
    ['request' => $cp1Request],
    ['network' => $mainnet],
    $wiringM07,
    $mainnet,
    'p2pkh',
    [],
    [0, 7],
);
$inspectedP2pkhStep = null;
foreach ($m07ByMode['1A']->inspectRoute('mainnet/p2pkh')->steps as $st) {
    if ($st->capability === 'p2pkh-payload') {
        $inspectedP2pkhStep = $st;
        break;
    }
}
$fresh1AP2pkh = $m07ByMode['1A']->derivePublic('xpub-c6-parity-key', [0, 7], $mainnet, 'p2pkh');
$check('area1_dispatch', '1.1b-cp1-lowering-drift-corrupted-tuple-emits-b58-05-while-inspect-and-1A-stay-p2pkhVersion-b58-00',
    $swappedField
    && $inspectedP2pkhStep !== null
    && ($inspectedP2pkhStep->parameters['version']['kind'] ?? null) === 'field-projection'
    && ($inspectedP2pkhStep->parameters['version']['field'] ?? null) === 'p2pkhVersion'
    && str_starts_with($fresh1AP2pkh->address, 'b58:00')
    && ($compactCorruptedOut['result'] ?? null) instanceof C6PublicAddressResult
    && str_starts_with($compactCorruptedOut['result']->address, 'b58:05')
    && $compactCorruptedOut['result']->address !== $fresh1AP2pkh->address
);

// 1.2 Exact parity across 1A, 1B, 1C on M06 2-route P2PKH-only assembly (5 provider contracts).
foreach ([$mainnet, $testnet] as $net) {
    $res1A = $m06ByMode['1A']->derivePublic('xpub-m06-key', [0, 1], $net, 'p2pkh');
    $res1B = $m06ByMode['1B']->derivePublic('xpub-m06-key', [0, 1], $net, 'p2pkh');
    $res1C = $m06ByMode['1C']->derivePublic('xpub-m06-key', [0, 1], $net, 'p2pkh');
    $check('area1_dispatch', "1.2-m06-parity-{$net->identifier}-p2pkh",
        $res1A->address === $res1B->address
        && $res1B->address === $res1C->address
        && count($m06ByMode['1A']->supportedRoutes) === 2
    );
}
$rejectsC6('area1_dispatch', '1.2-m06-rejects-p2wpkh-unsupported-intent', C6FailureReason::UNSUPPORTED_INTENT,
    static fn () => $m06ByMode['1A']->derivePublic('xpub-m06-key', [0, 1], $mainnet, 'p2wpkh'));

// 1.3 Pure connection-driven dataflow proof (zero $state['script'] heuristic):
// Inject distinct outputs at ['keyhash', 'ripe'] vs ['encode', 'scripthash', 'ripe'] and verify
// ['encode', 'script'] reads ['keyhash', 'ripe'], ['encode', 'scripthash', 'sha'] reads ['encode', 'script'],
// and ['encode', 'payload'] reads ['encode', 'scripthash', 'ripe'] across 1A, 1B, and 1C!
$seenShaInputs = [];
$keyHashBytes = str_repeat("\xaa", 20);
$scriptHashBytes = str_repeat("\xbb", 20);
$dataflowDoubles = [
    new CapabilityDouble('ripemd160', 'distinguish-keyhash-vs-scripthash', static function (array $ctx) use ($keyHashBytes, $scriptHashBytes): string {
        return $ctx['at'] === ['keyhash', 'ripe'] ? $keyHashBytes : $scriptHashBytes;
    }),
    new CapabilityDouble('sha256', 'capture-sha-input-by-occurrence', static function (array $ctx) use (&$seenShaInputs): string {
        $seenShaInputs[implode('/', $ctx['at'])] = $ctx['inputs']['bytes'];
        return hash('sha256', (string) $ctx['inputs']['bytes'], true);
    }),
];
$signetCat = QualificationCatalogue::withSignetProfile();
foreach (['1A', '1B', '1C'] as $mode) {
    $seenShaInputs = [];
    $qualAsm = QualificationAssemblyV6::build($signetCat, $wiringM07, $dataflowDoubles, $mode);
    $res = $qualAsm->derivePublic('xpub-dataflow-proof', [0], $mainnet, 'p2sh-p2wpkh');
    $expectedScript = "\x00\x14" . $keyHashBytes;
    $expectedAddress = 'b58:05' . bin2hex($scriptHashBytes);
    $check('area1_dispatch', "1.3-connection-driven-double-hash160-$mode",
        isset($seenShaInputs['keyhash/sha'])
        && strlen($seenShaInputs['keyhash/sha']) === 33
        && ($seenShaInputs['encode/scripthash/sha'] ?? null) === $expectedScript
        && $res->address === $expectedAddress
    );
}

// 1.4 C2 Replay (probe-plan-view, probe-node-consumption, probe-assembled-plan invariants):
// 1.4a Reversed dependent hash160 (ripe before sha) rejected at setup with 0 invocations.
$reversedHashSource = ShippedCatalogues::c4BitcoinDeclarationsV1();
$reversedHashSource[0]['steps'] = array_reverse($reversedHashSource[0]['steps']);
$reversedCat = QualificationCatalogue::fromInMemory(
    'reversed-hash160-control',
    $reversedHashSource,
    NetworkDefinitions::shipped(),
    ShippedCatalogues::bindingRowsForRevision(ShippedCatalogues::REVISION_M07_V1),
    ShippedCatalogues::M07_POLICIES,
    'public-address',
    true,
    true,
);
$countingSha = new LabC6Sha256Provider();
$countingWiring = ProviderWiring::forM07($c6ProviderEntriesM07(['sha256' => $countingSha]));
$rejectsC6('area1_dispatch', '1.4a-reversed-dependent-hash160-rejected-at-setup', C6FailureReason::INVALID_DEFINITION,
    static fn () => QualificationAssemblyV6::build($reversedCat, $countingWiring),
    'unknown-or-future-output');
$check('area1_dispatch', '1.4a-reversed-hash160-zero-provider-invocations', $countingSha->callCount() === 0);

// 1.4b Editing inspection views (2A blocked by readonly; 2B mutated/reordered) leaves bound dispatch unchanged!
foreach (['1A', '1B', '1C'] as $mode) {
    $asm = $m07ByMode[$mode];
    $before = $asm->derivePublic('xpub-edit-isolation', [1, 2], $mainnet, 'p2sh-p2wpkh');
    $arrView = $asm->inspectAsArray();
    $arrView['routes']['mainnet/p2sh-p2wpkh']['steps'] = array_reverse($arrView['routes']['mainnet/p2sh-p2wpkh']['steps']);
    $arrView['routes']['mainnet/p2sh-p2wpkh']['exports']['result'] = ['kind' => 'tampered'];
    $routeArr = $asm->inspectRouteAsArray('mainnet/p2sh-p2wpkh');
    $routeArr['steps'][0]['capability'] = 'tampered-cap';
    $after = $asm->derivePublic('xpub-edit-isolation', [1, 2], $mainnet, 'p2sh-p2wpkh');
    $check('area1_dispatch', "1.4b-editing-inspection-view-preserves-bound-dispatch-$mode",
        $after->address === $before->address
        && $asm->inspectRoute('mainnet/p2sh-p2wpkh')->steps[0]->capability === 'extended-public-key-admission'
    );
}

// 1.4c Independent-sibling `pair` flow order & exports intact across 1A, 1B, 1C (C1 fitness).
$syntheticCat = QualificationCatalogue::withSyntheticIndependentFlowProfile();
foreach (['1A', '1B', '1C'] as $mode) {
    $synthAsm = QualificationAssemblyV6::build($syntheticCat, $wiringM06, [], $mode);
    $log = new AuditExecutionLog();
    $out = $synthAsm->executeSyntheticRoute($syntheticNet, 'synthetic-two-results', 'ADDR-A', $log);
    $check('area1_dispatch', "1.4c-c1-independent-sibling-pair-order-and-exports-$mode",
        $log->trace === ['make-result', 'second-result-fixture']
        && $out['outputs'] === [
            'first' => 'make-result(ADDR-A)',
            'second' => 'second-result-fixture(ADDR-A)',
        ]
    );
}

// 1.4d Private-constructor BoundRoutePlan blocks direct forgery vs negative control UncheckedRouteArrayPlan.
$check('area1_dispatch', '1.4d-bound-route-plan-private-constructor-blocks-forgery', (static function (): bool {
    try {
        new BoundRoutePlan();
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'private');
    }
    return false;
})());
$synthAsm1A = QualificationAssemblyV6::build($syntheticCat, $wiringM06);
$check('area1_dispatch', '1.4d-qualification-default-mode-is-1A', $synthAsm1A->executionMode === '1A');
$pairRecord = $synthAsm1A->admittedPlanRecord('synthetic/synthetic-two-results');
$forgedPairPlan = $pairRecord->plan;
[$forgedPairPlan['outputs']['first'], $forgedPairPlan['outputs']['second']] = [
    $forgedPairPlan['outputs']['second'],
    $forgedPairPlan['outputs']['first'],
];
$unchecked = new UncheckedRouteArrayPlan($forgedPairPlan);
$forgedOut = $unchecked->invokeDirect(['address' => 'ADDR-A'], [], $wiringM06, $syntheticNet, 'synthetic-two-results');
$boundOut = $synthAsm1A->executeSyntheticRoute($syntheticNet, 'synthetic-two-results', 'ADDR-A')['outputs'];
$check('area1_dispatch', '1.4d-unchecked-control-exposes-forged-exports-vs-bound-plan',
    $forgedOut === ['first' => 'second-result-fixture(ADDR-A)', 'second' => 'make-result(ADDR-A)']
    && $boundOut === ['first' => 'make-result(ADDR-A)', 'second' => 'second-result-fixture(ADDR-A)']
);

// 1.5 Signet qualification profile across 1A, 1B, 1C (reusing unchanged C4 declarations).
foreach (['1A', '1B', '1C'] as $mode) {
    $signetAsm = QualificationAssemblyV6::build($signetCat, $wiringM07, [], $mode);
    $sP2pkh = $signetAsm->derivePublic('tpub-signet-key', [0, 3], $signet, 'p2pkh');
    $sP2sh = $signetAsm->derivePublic('upub-signet-key', [0, 3], $signet, 'p2sh-p2wpkh');
    $sP2wpkh = $signetAsm->derivePublic('vpub-signet-key', [0, 3], $signet, 'p2wpkh');
    $check('area1_dispatch', "1.5-signet-all-policies-$mode",
        count($signetAsm->supportedRoutes) === 9
        && $sP2pkh->network === 'signet' && str_starts_with($sP2pkh->address, 'b58:6f')
        && $sP2sh->network === 'signet' && str_starts_with($sP2sh->address, 'b58:c4')
        && $sP2wpkh->network === 'signet' && str_starts_with($sP2wpkh->address, 'tb1q')
    );
}

// =========================================================================
// AREA 2 — Single-Source-of-Truth Inspection & Auditability (2A vs 2B)
// =========================================================================

$dtoToComparableArray = static function (AssemblyInspectionView $v): array {
    $routes = [];
    foreach ($v->routes as $rk => $rv) {
        $steps = [];
        foreach ($rv->steps as $sv) {
            $steps[] = [
                'index' => $sv->index,
                'occurrencePath' => $sv->occurrencePath,
                'capability' => $sv->capability,
                'ownership' => $sv->ownership,
                'providerContract' => $sv->providerContract,
                'providerLabel' => $sv->providerLabel,
                'providerContracts' => $sv->providerContracts,
                'providerLabels' => $sv->providerLabels,
                'tier2DoubleLabel' => $sv->tier2DoubleLabel,
                'inputs' => $sv->inputs,
                'parameters' => $sv->parameters,
            ];
        }
        $routes[$rk] = [
            'routeKey' => $rv->routeKey,
            'networkId' => $rv->networkId,
            'policy' => $rv->policy,
            'root' => $rv->root,
            'bindingSetId' => $rv->bindingSetId,
            'targetsDigest' => $rv->targetsDigest,
            'occurrenceCompositionMap' => $rv->occurrenceCompositionMap,
            'steps' => $steps,
            'exports' => $rv->exports,
        ];
    }
    return [
        'revisionId' => $v->revisionId,
        'boundaryKind' => $v->boundaryKind,
        'executionMode' => $v->executionMode,
        'catalogueDigest' => $v->catalogueDigest,
        'preludeCapability' => $v->preludeCapability,
        'supportedRoutes' => $v->supportedRoutes,
        'providerBindings' => $v->providerBindings,
        'capabilityDoubles' => $v->capabilityDoubles,
        'routes' => $routes,
    ];
};

$containsNoLiveObjects = static function (mixed $node) use (&$containsNoLiveObjects): bool {
    if (is_object($node)) {
        if ($node instanceof AssemblyInspectionView
            || $node instanceof RouteInspectionView
            || $node instanceof StepInspectionView
        ) {
            foreach (get_object_vars($node) as $val) {
                if (!$containsNoLiveObjects($val)) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }
    if (is_array($node)) {
        foreach ($node as $val) {
            if (!$containsNoLiveObjects($val)) {
                return false;
            }
        }
    }
    return true;
};

// 2.1 Single-source-of-truth parity: 2A DTOs === 2B arrays === actual runtime execution trace on M07 (6 routes) & M06 (2 routes).
$m07Asm = $m07ByMode['1A'];
$m07Dto = $m07Asm->inspect();
$m07Arr = $m07Asm->inspectAsArray();
$check('area2_inspection', '2.1-m07-2a-equals-2b-and-zero-live-objects',
    $dtoToComparableArray($m07Dto) === $m07Arr
    && $containsNoLiveObjects($m07Dto)
    && $containsNoLiveObjects($m07Arr)
    && $m07Dto->executionMode === '1A'
    && $m07Dto->preludeCapability === 'raw-public-request-admission'
    && count($m07Dto->providerBindings) === 6
    && $m07Dto->capabilityDoubles === []
);

foreach ([$mainnet, $testnet] as $net) {
    foreach (['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'] as $policy) {
        $routeKey = $net->identifier . '/' . $policy;
        $log = new AuditExecutionLog();
        $m07Asm->derivePublic('xpub-inspect-parity', [0], $net, $policy, $log);
        $rDto = $m07Asm->inspectRoute($routeKey);
        $rArr = $m07Asm->inspectRouteAsArray($routeKey);
        $inspectedCaps = array_merge(
            [$m07Dto->preludeCapability],
            array_map(static fn (StepInspectionView $s): string => $s->capability, $rDto->steps),
        );
        $check('area2_inspection', "2.1-m07-route-trace-matches-inspection-$routeKey",
            $inspectedCaps === $log->trace
            && $m07Arr['routes'][$routeKey] === $rArr
            && $rDto->routeKey === $routeKey
            && $rDto->networkId === $net->identifier
            && $rDto->policy === $policy
        );
    }
}

$m06Asm = $m06ByMode['1A'];
$m06Dto = $m06Asm->inspect();
$m06Arr = $m06Asm->inspectAsArray();
$check('area2_inspection', '2.1-m06-2a-equals-2b-5-contracts',
    $dtoToComparableArray($m06Dto) === $m06Arr
    && count($m06Dto->providerBindings) === 5
    && !isset($m06Dto->providerBindings['segwit-v0-keyhash-encoder'])
    && count($m06Dto->routes) === 2
);

// 2.2 Verify exact owned vs. delegated step classification and contracted provider labels on p2sh-p2wpkh + p2wpkh.
$p2shStepsByCap = [];
foreach ($m07Asm->inspectRoute('mainnet/p2sh-p2wpkh')->steps as $s) {
    $p2shStepsByCap[$s->capability] = $s;
}
$p2wpkhStepsByCap = [];
foreach ($m07Asm->inspectRoute('mainnet/p2wpkh')->steps as $s) {
    $p2wpkhStepsByCap[$s->capability] = $s;
}
$p2pkhStepsByCap = [];
foreach ($m07Asm->inspectRoute('mainnet/p2pkh')->steps as $s) {
    $p2pkhStepsByCap[$s->capability] = $s;
}

$check('area2_inspection', '2.2-owned-vs-delegated-and-provider-contracts-exact',
    $p2shStepsByCap['extended-public-key-admission']->ownership === 'owned'
    && $p2shStepsByCap['extended-public-key-admission']->providerContract === null
    && $p2shStepsByCap['extended-public-key-admission']->providerContracts === ['base58check', 'public-point-operations']
    && isset($p2shStepsByCap['extended-public-key-admission']->providerLabels['base58check'])
    && isset($p2shStepsByCap['extended-public-key-admission']->providerLabels['public-point-operations'])
    && $p2shStepsByCap['ckd-public-path']->ownership === 'owned'
    && $p2shStepsByCap['ckd-public-path']->providerContracts === ['hmac-sha512', 'sha256', 'ripemd160', 'public-point-operations']
    && count($p2shStepsByCap['ckd-public-path']->providerLabels) === 4
    && $p2shStepsByCap['sha256']->ownership === 'delegated'
    && $p2shStepsByCap['sha256']->providerContract === 'sha256'
    && str_contains((string) $p2shStepsByCap['sha256']->providerLabel, 'LabC6Sha256Provider#lab-c6-sha256')
    && $p2shStepsByCap['ripemd160']->ownership === 'delegated'
    && $p2shStepsByCap['ripemd160']->providerContract === 'ripemd160'
    && $p2shStepsByCap['witness-v0-keyhash-script']->ownership === 'owned'
    && $p2shStepsByCap['witness-v0-keyhash-script']->providerContracts === []
    && $p2shStepsByCap['p2sh-payload']->ownership === 'owned'
    && $p2shStepsByCap['p2sh-payload']->providerContracts === []
    && $p2shStepsByCap['base58check-encode']->ownership === 'delegated'
    && $p2shStepsByCap['base58check-encode']->providerContract === 'base58check'
    && $p2shStepsByCap['public-address-result']->ownership === 'owned'
    && $p2shStepsByCap['public-address-result']->providerContracts === []
    && $p2pkhStepsByCap['p2pkh-payload']->ownership === 'owned'
    && $p2pkhStepsByCap['p2pkh-payload']->providerContracts === []
    && $p2wpkhStepsByCap['segwit-v0-keyhash-encode']->ownership === 'delegated'
    && $p2wpkhStepsByCap['segwit-v0-keyhash-encode']->providerContract === 'segwit-v0-keyhash-encoder'
    && str_contains((string) $p2wpkhStepsByCap['segwit-v0-keyhash-encode']->providerLabel, 'LabC6SegwitV0EncoderProvider#lab-c6-segwit')
);

// 2.3 Tier-2 CapabilityDouble visibility in both 2A & 2B on QualificationAssemblyV6.
$qualWithDouble = QualificationAssemblyV6::build(
    $signetCat,
    $wiringM07,
    [new CapabilityDouble('witness-v0-keyhash-script', 'audit-script-double', static fn (array $ctx): string => "\x00\x14" . $ctx['inputs']['keyHash'])],
);
$qDto = $qualWithDouble->inspect();
$qArr = $qualWithDouble->inspectAsArray();
$qLog = new AuditExecutionLog();
$qualWithDouble->derivePublic('xpub-qual-inspect', [0], $mainnet, 'p2sh-p2wpkh', $qLog);
$scriptStepDto = $qDto->routes['mainnet/p2sh-p2wpkh']->steps[4];
$check('area2_inspection', '2.3-tier2-double-reflected-in-2a-2b-and-runtime-log',
    $dtoToComparableArray($qDto) === $qArr
    && $containsNoLiveObjects($qDto)
    && $containsNoLiveObjects($qArr)
    && $qDto->capabilityDoubles === ['witness-v0-keyhash-script' => 'audit-script-double']
    && $scriptStepDto->capability === 'witness-v0-keyhash-script'
    && $scriptStepDto->tier2DoubleLabel === 'audit-script-double'
    && count($qLog->doubleCalls) === 1
    && $qLog->doubleCalls[0]['label'] === 'audit-script-double'
);

// 2.4 CP-2A Immutability & detachment counter-proofs on 2A DTOs and 2B arrays.
$check('area2_inspection', '2.4-cp2a-readonly-blocks-property-nested-array-and-ref-writes', (static function () use ($m07Dto): bool {
    $blocked = 0;
    try { $m07Dto->executionMode = 'hacked'; } catch (\Error) { ++$blocked; }
    try { $m07Dto->routes['mainnet/p2pkh']->policy = 'hacked'; } catch (\Error) { ++$blocked; }
    try { $m07Dto->routes['mainnet/p2pkh']->steps[0]->capability = 'hacked'; } catch (\Error) { ++$blocked; }
    try { $m07Dto->routes['mainnet/p2pkh']->steps[0]->inputs['request'] = ['kind' => 'tampered']; } catch (\Error) { ++$blocked; }
    try {
        $ref =& $m07Dto->routes['mainnet/p2pkh']->steps[0]->inputs;
        $ref['request'] = ['kind' => 'tampered-ref'];
    } catch (\Error) {
        ++$blocked;
    }
    return $blocked === 5;
})());

$beforeCp2a = $m07Asm->derivePublic('xpub-cp2a-isolation', [0, 2], $mainnet, 'p2pkh');
$inputsCopy = $m07Dto->routes['mainnet/p2pkh']->steps[0]->inputs;
$copyAlias =& $inputsCopy['request'];
$copyAlias = ['kind' => 'tampered-copy-alias'];
$afterCp2a = $m07Asm->derivePublic('xpub-cp2a-isolation', [0, 2], $mainnet, 'p2pkh');
$dtoRepeat1 = $m07Asm->inspect();
$dtoRepeat2 = $m07Asm->inspect();
$check('area2_inspection', '2.4-cp2a-alias-copy-leaves-dto-and-derivePublic-untouched-and-inspect-detached',
    $m07Dto->routes['mainnet/p2pkh']->steps[0]->inputs['request'] === ['kind' => 'root-input', 'port' => 'request']
    && $m07Asm->inspectRoute('mainnet/p2pkh')->steps[0]->inputs['request'] === ['kind' => 'root-input', 'port' => 'request']
    && $afterCp2a->address === $beforeCp2a->address
    && $dtoRepeat1 !== $dtoRepeat2
    && $dtoToComparableArray($dtoRepeat1) === $dtoToComparableArray($dtoRepeat2)
);

$detached2B = $m07Asm->inspectAsArray();
$aliasRef =& $detached2B['routes']['mainnet/p2pkh']['steps'][0]['capability'];
$aliasRef = 'aliased-mutation';
$detached2B['providerBindings']['sha256'] = 'mutated-provider';
$fresh2B = $m07Asm->inspectAsArray();
$check('area2_inspection', '2.4-2b-array-mutation-and-alias-detached',
    $fresh2B['routes']['mainnet/p2pkh']['steps'][0]['capability'] === 'extended-public-key-admission'
    && $fresh2B['providerBindings']['sha256'] !== 'mutated-provider'
);

// =========================================================================
// AREA 3 — Failure Taxonomy (3.1A/3.1B, 3.2A/3.2B, 3.3A/3.3B),
//          Full-Stage Abort Matrix, & #[\SensitiveParameter] Trace Redaction
// =========================================================================

// 3.1A (INTERNAL_FAILURE) vs 3.1B (RAW_ERROR_CONTROL) across ALL 5 owned-code defect triggers!
// Trigger 1: Missing 5B entry on non-C4 profile.
$rejectsC6('area3_failures', '3.1a-trigger1-missing-5b-entry-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => $synthAsm1A->derivePublicWithDefectPolicy('xpub-k', [0], $mainnet, 'p2pkh', null, C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE));
$check('area3_failures', '3.1b-trigger1-missing-5b-entry-raw-error-escapes', (static function () use ($synthAsm1A, $mainnet): bool {
    try {
        $synthAsm1A->derivePublicWithDefectPolicy('xpub-k', [0], $mainnet, 'p2pkh', null, C6DefectPolicy::RAW_ERROR_CONTROL);
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'RAW_OWNED_DEFECT');
    }
    return false;
})());

// Trigger 2: Unknown capability tag reaching dispatcher.
$unknownCapNode = new ProbeCapabilityNode(['bad'], 'unknown-capability-xyz', [], []);
$rejectsC6('area3_failures', '3.1a-trigger2-unknown-capability-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => DirectNodeFrameExecutor::executeRawPlan([$unknownCapNode], [], false, [], [], $wiringM07, [], $mainnet, 'p2pkh', null, null, C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE));
$check('area3_failures', '3.1b-trigger2-unknown-capability-raw-error-escapes', (static function () use ($unknownCapNode, $wiringM07, $mainnet): bool {
    try {
        DirectNodeFrameExecutor::executeRawPlan([$unknownCapNode], [], false, [], [], $wiringM07, [], $mainnet, 'p2pkh', null, null, C6DefectPolicy::RAW_ERROR_CONTROL);
    } catch (\UnhandledMatchError $e) {
        return str_contains($e->getMessage(), 'unknown-capability-xyz');
    }
    return false;
})());

// Trigger 3: Uninitialized frame slot (reading ['sha'].digest before ['sha'] runs).
$uninitNode = new ProbeCapabilityNode(['ripe'], 'ripemd160', ['bytes' => new ProbeOutputOrigin(['sha'], 'digest')], []);
$rejectsC6('area3_failures', '3.1a-trigger3-uninitialized-frame-slot-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => DirectNodeFrameExecutor::executeRawPlan([$uninitNode], ['digest' => new ProbeOutputOrigin(['ripe'], 'digest')], false, [], [], $wiringM07, [], $mainnet, 'p2pkh', null, null, C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE));
$check('area3_failures', '3.1b-trigger3-uninitialized-frame-slot-raw-error-escapes', (static function () use ($uninitNode, $wiringM07, $mainnet): bool {
    try {
        DirectNodeFrameExecutor::executeRawPlan([$uninitNode], ['digest' => new ProbeOutputOrigin(['ripe'], 'digest')], false, [], [], $wiringM07, [], $mainnet, 'p2pkh', null, null, C6DefectPolicy::RAW_ERROR_CONTROL);
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'Uninitialized frame slot');
    }
    return false;
})());

// Trigger 4: public-address-result runtime context mismatch (request network/policy disagrees with bound route).
$mismatchNode = new ProbeCapabilityNode(
    ['result'],
    'public-address-result',
    ['request' => new ProbeRootInput('request'), 'address' => new ProbeRootInput('address')],
    [],
);
$wrongNetReq = new C6AdmittedPublicRequest('testnet', 'p2pkh', 'xpub-mismatch', [0]);
$rejectsC6('area3_failures', '3.1a-trigger4-result-context-mismatch-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => DirectNodeFrameExecutor::executeRawPlan([$mismatchNode], ['result' => new ProbeOutputOrigin(['result'], 'result')], false, ['request' => $wrongNetReq, 'address' => 'b58:0011'], [], $wiringM07, [], $mainnet, 'p2pkh', [0], null, C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE));
$check('area3_failures', '3.1b-trigger4-result-context-mismatch-raw-error-escapes', (static function () use ($mismatchNode, $wrongNetReq, $wiringM07, $mainnet): bool {
    try {
        DirectNodeFrameExecutor::executeRawPlan([$mismatchNode], ['result' => new ProbeOutputOrigin(['result'], 'result')], false, ['request' => $wrongNetReq, 'address' => 'b58:0011'], [], $wiringM07, [], $mainnet, 'p2pkh', [0], null, C6DefectPolicy::RAW_ERROR_CONTROL);
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'public-address-result runtime context mismatch');
    }
    return false;
})());

// Trigger 5: Unexpected owned-code \Error inside capability execution.
$ownedErrDouble = new CapabilityDouble('p2pkh-payload', 'owned-bug-trigger', static function (array $ctx): never {
    throw new \Error('INJECTED_OWNED_ERROR:unexpected-null-deref');
});
$ownedErrAsm = QualificationAssemblyV6::build($signetCat, $wiringM07, [$ownedErrDouble]);
$rejectsC6('area3_failures', '3.1a-trigger5-unexpected-owned-error-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => $ownedErrAsm->derivePublicWithDefectPolicy('xpub-k', [0], $mainnet, 'p2pkh', null, C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE));
$check('area3_failures', '3.1b-trigger5-unexpected-owned-error-raw-error-escapes', (static function () use ($ownedErrAsm, $mainnet): bool {
    try {
        $ownedErrAsm->derivePublicWithDefectPolicy('xpub-k', [0], $mainnet, 'p2pkh', null, C6DefectPolicy::RAW_ERROR_CONTROL);
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'INJECTED_OWNED_ERROR');
    }
    return false;
})());

// 3.2A (INTERNAL_FAILURE) vs 3.2B (INVALID_CHILD) on C6PointAdditionOutcome:
$validKey02 = "\x02" . str_repeat("\x12", 32);
$validKey03 = "\x03" . str_repeat("\x34", 32);
$finite02 = C6PointAdditionOutcome::finite($validKey02);
$finite03 = C6PointAdditionOutcome::finite($validKey03);
$inf = C6PointAdditionOutcome::confirmedInfinity();
$check('area3_failures', '3.2-finite-outcomes-valid-02-and-03',
    !$finite02->isInfinity() && $finite02->compressedPublicKey() === $validKey02
    && !$finite03->isInfinity() && $finite03->compressedPublicKey() === $validKey03
    && $inf->isInfinity()
);
foreach ([
    'empty' => '',
    'short-32B' => "\x02" . str_repeat("\x11", 31),
    'long-34B' => "\x02" . str_repeat("\x11", 33),
    'uncompressed-04' => "\x04" . str_repeat("\x11", 32),
    'zero-prefix-00' => "\x00" . str_repeat("\x11", 32),
] as $badLabel => $badKey) {
    $rejectsC6('area3_failures', "3.2-finite-rejects-$badLabel", C6FailureReason::PROVIDER_FAILURE,
        static fn () => C6PointAdditionOutcome::finite($badKey));
}

// Ordinary case: well-behaved ckd-public-path checks isInfinity() FIRST -> INVALID_CHILD in both 3.2A and 3.2B!
$infWiring = ProviderWiring::forM07($c6ProviderEntriesM07([
    'public-point-operations' => new LabC6PublicPointOperationsProvider(returnInfinityOnCall: 1),
]));
$infAsm = ShippedAssemblyV6::buildShipped($infWiring);
$rejectsC6('area3_failures', '3.2-ordinary-well-behaved-ckd-returns-invalid-child', C6FailureReason::INVALID_CHILD,
    static fn () => $infAsm->derivePublic('xpub-inf-test', [0], $mainnet, 'p2pkh'));

// Distinguishing case (CP-2): buggy ckd-public-path omitting isInfinity() check!
// Under 3.2A (compressedPublicKey()) -> fails loudly with INTERNAL_FAILURE.
// Under 3.2B (compressedPublicKeyAsInvalidChild()) -> falsely passes as INVALID_CHILD!
$rejectsC6('area3_failures', '3.2a-distinguishing-buggy-consumer-exposes-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => $inf->compressedPublicKey());
$rejectsC6('area3_failures', '3.2b-distinguishing-buggy-consumer-masks-as-invalid-child', C6FailureReason::INVALID_CHILD,
    static fn () => $inf->compressedPublicKeyAsInvalidChild());

$cp2BuggyCkd32A = new CapabilityDouble('ckd-public-path', 'cp2-buggy-ckd-omits-isInfinity-32A', static function (array $ctx): never {
    $pointOps = new LabC6PublicPointOperationsProvider(returnInfinityOnCall: 1);
    $outcome = $pointOps->addScalarOutcome($ctx['inputs']['parent']->publicKey, str_repeat("\x33", 32));
    // Buggy consumer omits if ($outcome->isInfinity()) check and reads compressedPublicKey() directly!
    $outcome->compressedPublicKey();
    throw new \LogicException('unreachable');
});
$cp2BuggyCkd32B = new CapabilityDouble('ckd-public-path', 'cp2-buggy-ckd-omits-isInfinity-32B', static function (array $ctx): never {
    $pointOps = new LabC6PublicPointOperationsProvider(returnInfinityOnCall: 1);
    $outcome = $pointOps->addScalarOutcome($ctx['inputs']['parent']->publicKey, str_repeat("\x33", 32));
    // Buggy consumer omits if ($outcome->isInfinity()) check under 3.2B control!
    $outcome->compressedPublicKeyAsInvalidChild();
    throw new \LogicException('unreachable');
});
$cp2Asm32A = QualificationAssemblyV6::build($signetCat, $wiringM07, [$cp2BuggyCkd32A]);
$cp2Asm32B = QualificationAssemblyV6::build($signetCat, $wiringM07, [$cp2BuggyCkd32B]);
$rejectsC6('area3_failures', '3.2a-cp2-buggy-ckd-omitting-isInfinity-fails-loudly-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => $cp2Asm32A->derivePublic('xpub-cp2-inf', [0], $mainnet, 'p2pkh'));
$rejectsC6('area3_failures', '3.2b-cp2-buggy-ckd-omitting-isInfinity-falsely-passes-invalid-child', C6FailureReason::INVALID_CHILD,
    static fn () => $cp2Asm32B->derivePublic('xpub-cp2-inf', [0], $mainnet, 'p2pkh'));

// 3.3A (\BadMethodCallException) vs 3.3B (C6PrimitivesException(INTERNAL_FAILURE)) for disabled serialization!
$immutableC6Instances = [
    'C6PointAdditionOutcome' => $finite02,
    'C6PublicAddressResult' => $mP2pkh,
    'C6AdmittedPublicRequest' => new C6AdmittedPublicRequest('mainnet', 'p2pkh', 'xpub-ser', [0]),
    'C6ExtendedPublicNode' => new C6ExtendedPublicNode("\x04\x88\xb2\x1e", 3, "\x00\x00\x00\x00", 0, str_repeat("\x11", 32), $validKey02),
    'CompiledRoutePlan' => CompiledRoutePlan::compile([], []),
    'AssemblyInspectionView' => $m07Dto,
    'RouteInspectionView' => $m07Asm->inspectRoute('mainnet/p2pkh'),
    'StepInspectionView' => $m07Asm->inspectRoute('mainnet/p2pkh')->steps[0],
    'AssemblyLimits' => AssemblyLimits::defaultLimits(),
    'ShippedAssemblyV6' => $m07Asm,
    'QualificationAssemblyV6' => $qualWithDouble,
];
foreach ($immutableC6Instances as $clsLabel => $inst) {
    $clsName = get_class($inst);
    $check('area3_failures', "3.3a-serialize-blocked-bad-method-call-$clsLabel", (static function () use ($inst): bool {
        try {
            serialize($inst);
        } catch (\BadMethodCallException $e) {
            return str_contains($e->getMessage(), 'Serialization is disabled');
        }
        return false;
    })());
    $check('area3_failures', "3.3a-unserialize-blocked-bad-method-call-$clsLabel", (static function () use ($clsName): bool {
        try {
            unserialize('O:' . strlen($clsName) . ':"' . $clsName . '":0:{}');
        } catch (\BadMethodCallException $e) {
            return str_contains($e->getMessage(), 'Serialization is disabled');
        }
        return false;
    })());
}
// Candidate 3.3B control & CP-3 (serialize($result) throws \BadMethodCallException under 3.3A vs false C6PrimitivesException under 3.3B):
$check('area3_failures', '3.3a-cp3-serialize-result-throws-bad-method-call-not-c6-domain-exception', (static function () use ($mP2pkh): bool {
    try {
        serialize($mP2pkh);
    } catch (C6PrimitivesException) {
        return false;
    } catch (\BadMethodCallException $e) {
        return str_contains($e->getMessage(), 'Serialization is disabled');
    }
    return false;
})());
$ctrl33b = new SerializationGuardControl33B();
$rejectsC6('area3_failures', '3.3b-cp3-control-serialize-throws-false-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => serialize($ctrl33b));
$rejectsC6('area3_failures', '3.3b-control-unserialize-throws-internal-failure', C6FailureReason::INTERNAL_FAILURE, static function (): void {
    $cls = SerializationGuardControl33B::class;
    unserialize('O:' . strlen($cls) . ':"' . $cls . '":0:{}');
});

// 3.4 Full-Stage Abort Matrix across ALL 3 policies (p2pkh, p2sh-p2wpkh, p2wpkh)!
$assertAbort = static function (
    string $label,
    C6FailureReason $expectedReason,
    array $expectedTrace,
    callable $invoke,
) use ($check, $rejectsC6): void {
    $log = new AuditExecutionLog();
    $rejectsC6('area3_failures', $label, $expectedReason, static fn () => $invoke($log));
    $check('area3_failures', "$label-exact-abort-trace", $log->trace === $expectedTrace);
};

foreach (['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'] as $policy) {
    $p = "abort-$policy";
    // Stage 1a: network
    $assertAbort("$p-stage-network-unsupported", C6FailureReason::UNSUPPORTED_INTENT,
        ['raw-public-request-admission'],
        static fn (AuditExecutionLog $l) => $m07Asm->derivePublic('xpub-ok', [0], $signet, $policy, $l));
    // Stage 1b: path
    $assertAbort("$p-stage-path-empty", C6FailureReason::PATH_BOUNDS,
        ['raw-public-request-admission'],
        static fn (AuditExecutionLog $l) => $m07Asm->derivePublic('xpub-ok', [], $mainnet, $policy, $l));
    // Stage 1c: policy
    $assertAbort("$p-stage-policy-unsupported", C6FailureReason::UNSUPPORTED_INTENT,
        ['raw-public-request-admission'],
        static fn (AuditExecutionLog $l) => $m07Asm->derivePublic('xpub-ok', [0], $mainnet, 'p2tr', $l));
    // Stage 1d: key
    $assertAbort("$p-stage-key-over-160B", C6FailureReason::MALFORMED_INPUT,
        ['raw-public-request-admission'],
        static fn (AuditExecutionLog $l) => $m07Asm->derivePublic(str_repeat('x', 161), [0], $mainnet, $policy, $l));
    // Stage: admit (UNSUPPORTED_VERSION & INCOMPATIBLE_INTENT & provider fault)
    $assertAbort("$p-stage-admit-unsupported-version", C6FailureReason::UNSUPPORTED_VERSION,
        ['raw-public-request-admission', 'extended-public-key-admission'],
        static fn (AuditExecutionLog $l) => $m07Asm->derivePublic('unsupported-ver:abc', [0], $mainnet, $policy, $l));
    $assertAbort("$p-stage-admit-incompatible-intent", C6FailureReason::INCOMPATIBLE_INTENT,
        ['raw-public-request-admission', 'extended-public-key-admission'],
        static fn (AuditExecutionLog $l) => $m07Asm->derivePublic('wrong-policy:abc', [0], $mainnet, $policy, $l));
    $admitFaultAsm = ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($c6ProviderEntriesM07(['public-point-operations' => new LabC6PublicPointOperationsProvider(faultOnAdmit: true)])),
    );
    $assertAbort("$p-stage-admit-provider-fault", C6FailureReason::PROVIDER_FAILURE,
        ['raw-public-request-admission', 'extended-public-key-admission'],
        static fn (AuditExecutionLog $l) => $admitFaultAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
    // Stage: derive depth (PATH_BOUNDS) & INVALID_CHILD
    $assertAbort("$p-stage-derive-depth-bounds", C6FailureReason::PATH_BOUNDS,
        ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path'],
        static fn (AuditExecutionLog $l) => $m07Asm->derivePublic('fixture-key-depth-254', [0, 1], $mainnet, $policy, $l));
    $infPolicyAsm = ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($c6ProviderEntriesM07(['public-point-operations' => new LabC6PublicPointOperationsProvider(returnInfinityOnCall: 1)])),
    );
    $assertAbort("$p-stage-derive-invalid-child", C6FailureReason::INVALID_CHILD,
        ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path'],
        static fn (AuditExecutionLog $l) => $infPolicyAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
    // Stage: keyhash.sha256 (call #2: call #1 is parent fingerprint inside ckd-public-path)
    $khShaAsm = ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($c6ProviderEntriesM07(['sha256' => new LabC6Sha256Provider(failOnCall: 2)])),
    );
    $assertAbort("$p-stage-keyhash-sha256", C6FailureReason::PROVIDER_FAILURE,
        ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256'],
        static fn (AuditExecutionLog $l) => $khShaAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
    // Stage: keyhash.ripemd160 (call #2)
    $khRipeAsm = ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($c6ProviderEntriesM07(['ripemd160' => new LabC6Ripemd160Provider(failOnCall: 2)])),
    );
    $assertAbort("$p-stage-keyhash-ripemd160", C6FailureReason::PROVIDER_FAILURE,
        ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256', 'ripemd160'],
        static fn (AuditExecutionLog $l) => $khRipeAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));

    if ($policy === 'p2sh-p2wpkh') {
        // Stage: script (Tier-2 fault)
        $scriptFaultAsm = QualificationAssemblyV6::build(
            $signetCat,
            $wiringM07,
            [new CapabilityDouble('witness-v0-keyhash-script', 'fault-script', static fn (): never => throw new \RuntimeException('script-fault'))],
        );
        $assertAbort("$p-stage-script", C6FailureReason::PROVIDER_FAILURE,
            ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256', 'ripemd160', 'witness-v0-keyhash-script'],
            static fn (AuditExecutionLog $l) => $scriptFaultAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
        // Stage: scripthash.sha256 (call #3)
        $shShaAsm = ShippedAssemblyV6::buildShipped(
            ProviderWiring::forM07($c6ProviderEntriesM07(['sha256' => new LabC6Sha256Provider(failOnCall: 3)])),
        );
        $assertAbort("$p-stage-scripthash-sha256", C6FailureReason::PROVIDER_FAILURE,
            ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256', 'ripemd160', 'witness-v0-keyhash-script', 'sha256'],
            static fn (AuditExecutionLog $l) => $shShaAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
        // Stage: scripthash.ripemd160 (call #3)
        $shRipeAsm = ShippedAssemblyV6::buildShipped(
            ProviderWiring::forM07($c6ProviderEntriesM07(['ripemd160' => new LabC6Ripemd160Provider(failOnCall: 3)])),
        );
        $assertAbort("$p-stage-scripthash-ripemd160", C6FailureReason::PROVIDER_FAILURE,
            ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256', 'ripemd160', 'witness-v0-keyhash-script', 'sha256', 'ripemd160'],
            static fn (AuditExecutionLog $l) => $shRipeAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
        // Stage: payload (p2sh-payload)
        $p2shPayloadFaultAsm = QualificationAssemblyV6::build(
            $signetCat,
            $wiringM07,
            [new CapabilityDouble('p2sh-payload', 'fault-p2sh-payload', static fn (): never => throw new \RuntimeException('payload-fault'))],
        );
        $assertAbort("$p-stage-payload", C6FailureReason::PROVIDER_FAILURE,
            ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256', 'ripemd160', 'witness-v0-keyhash-script', 'sha256', 'ripemd160', 'p2sh-payload'],
            static fn (AuditExecutionLog $l) => $p2shPayloadFaultAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
        // Stage: encode (base58check-encode)
        $encFaultAsm = ShippedAssemblyV6::buildShipped(
            ProviderWiring::forM07($c6ProviderEntriesM07(['base58check' => new LabC6Base58CheckProvider(faultOnEncode: true)])),
        );
        $assertAbort("$p-stage-encode", C6FailureReason::PROVIDER_FAILURE,
            ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256', 'ripemd160', 'witness-v0-keyhash-script', 'sha256', 'ripemd160', 'p2sh-payload', 'base58check-encode'],
            static fn (AuditExecutionLog $l) => $encFaultAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
    } elseif ($policy === 'p2pkh') {
        // Stage: payload (p2pkh-payload)
        $p2pkhPayloadFaultAsm = QualificationAssemblyV6::build(
            $signetCat,
            $wiringM07,
            [new CapabilityDouble('p2pkh-payload', 'fault-p2pkh-payload', static fn (): never => throw new \RuntimeException('payload-fault'))],
        );
        $assertAbort("$p-stage-payload", C6FailureReason::PROVIDER_FAILURE,
            ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256', 'ripemd160', 'p2pkh-payload'],
            static fn (AuditExecutionLog $l) => $p2pkhPayloadFaultAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
        // Stage: encode (base58check-encode)
        $encFaultAsm = ShippedAssemblyV6::buildShipped(
            ProviderWiring::forM07($c6ProviderEntriesM07(['base58check' => new LabC6Base58CheckProvider(faultOnEncode: true)])),
        );
        $assertAbort("$p-stage-encode", C6FailureReason::PROVIDER_FAILURE,
            ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256', 'ripemd160', 'p2pkh-payload', 'base58check-encode'],
            static fn (AuditExecutionLog $l) => $encFaultAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
    } else {
        // p2wpkh Stage: encode (segwit-v0-keyhash-encode)
        $encFaultAsm = ShippedAssemblyV6::buildShipped(
            ProviderWiring::forM07($c6ProviderEntriesM07(['segwit-v0-keyhash-encoder' => new LabC6SegwitV0EncoderProvider(faultOnEncode: true)])),
        );
        $assertAbort("$p-stage-encode", C6FailureReason::PROVIDER_FAILURE,
            ['raw-public-request-admission', 'extended-public-key-admission', 'ckd-public-path', 'sha256', 'ripemd160', 'segwit-v0-keyhash-encode'],
            static fn (AuditExecutionLog $l) => $encFaultAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
    }

    // Stage: result (public-address-result)
    $resFaultAsm = QualificationAssemblyV6::build(
        $signetCat,
        $wiringM07,
        [new CapabilityDouble('public-address-result', 'fault-result', static fn (): never => throw new \Error('INJECTED_OWNED_ERROR:result-defect'))],
    );
    $assertAbort("$p-stage-result-owned-defect", C6FailureReason::INTERNAL_FAILURE,
        $expectedTracesByPolicy[$policy],
        static fn (AuditExecutionLog $l) => $resFaultAsm->derivePublic('xpub-ok', [0], $mainnet, $policy, $l));
}

// 3.4b CP-5: M02 O02/O06 exact 78-byte compound-fault precedence regressions in admitExtendedPublicKey():
// Stage 2 (depth=0 metadata) -> Stage 3 (public-version eligibility) -> Stage 4a (point validity) -> Stage 4b (intent compatibility).
$mainnetVersions = $mainnet->versionsByPolicy();
$xpubHex = $mainnetVersions['p2pkh'];
$ypubHex = $mainnetVersions['p2sh-p2wpkh'];
$unknownVerHex = 'deadbeef';
$validPt02 = "\x02" . str_repeat("\x22", 32);
$badPt04 = "\x04" . str_repeat("\x22", 32);
$make78B = static fn (string $verHex, int $depth, string $parentFp, int $childNum, string $pubKey): string =>
    hex2bin($verHex) . chr($depth) . $parentFp . pack('N', $childNum) . str_repeat("\x11", 32) . $pubKey;

$cp5Payloads = [
    'k-depth0-nzfp-unkver' => $make78B($unknownVerHex, 0, "\x01\x02\x03\x04", 0, $badPt04),
    'k-depth0-nzchild-unkver' => $make78B($unknownVerHex, 0, "\x00\x00\x00\x00", 1, $badPt04),
    'k-unkver-badpt04' => $make78B($unknownVerHex, 1, "\x01\x02\x03\x04", 0, $badPt04),
    'k-ypub-badpt04' => $make78B($ypubHex, 1, "\x01\x02\x03\x04", 0, $badPt04),
    'k-ypub-validpt' => $make78B($ypubHex, 1, "\x01\x02\x03\x04", 0, $validPt02),
    'k-xpub-valid-depth0' => $make78B($xpubHex, 0, "\x00\x00\x00\x00", 0, $validPt02),
];
$cp5Asm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'base58check' => new LabC6Base58CheckProvider(decodePayloadMap: $cp5Payloads),
    ])),
);
$rejectsC6('area3_failures', '3.4b-cp5-depth0-nonzero-parentFp-unknown-version-malformed-input', C6FailureReason::MALFORMED_INPUT,
    static fn () => $cp5Asm->derivePublic('k-depth0-nzfp-unkver', [0], $mainnet, 'p2pkh'));
$rejectsC6('area3_failures', '3.4b-cp5-depth0-nonzero-childNum-unknown-version-malformed-input', C6FailureReason::MALFORMED_INPUT,
    static fn () => $cp5Asm->derivePublic('k-depth0-nzchild-unkver', [0], $mainnet, 'p2pkh'));
$rejectsC6('area3_failures', '3.4b-cp5-unknown-version-bad-point-0x04-unsupported-version', C6FailureReason::UNSUPPORTED_VERSION,
    static fn () => $cp5Asm->derivePublic('k-unkver-badpt04', [0], $mainnet, 'p2pkh'));
$rejectsC6('area3_failures', '3.4b-cp5-ypub-bad-point-0x04-policy-p2pkh-malformed-input', C6FailureReason::MALFORMED_INPUT,
    static fn () => $cp5Asm->derivePublic('k-ypub-badpt04', [0], $mainnet, 'p2pkh'));
$rejectsC6('area3_failures', '3.4b-cp5-ypub-valid-point-policy-p2pkh-incompatible-intent', C6FailureReason::INCOMPATIBLE_INTENT,
    static fn () => $cp5Asm->derivePublic('k-ypub-validpt', [0], $mainnet, 'p2pkh'));
$cp5ValidRes = $cp5Asm->derivePublic('k-xpub-valid-depth0', [0], $mainnet, 'p2pkh');
$check('area3_failures', '3.4b-cp5-xpub-valid-point-depth0-zero-fp-child-succeeds',
    $cp5ValidRes instanceof C6PublicAddressResult
    && $cp5ValidRes->network === 'mainnet'
    && $cp5ValidRes->policy === 'p2pkh'
    && str_starts_with($cp5ValidRes->address, 'b58:00')
);

// 3.5 CP-4: #[\SensitiveParameter] Stack-Trace & Raw getTrace()[*]['args'] Sanitization under zend.exception_ignore_args=0!
$canaryKey = 'xpub6CANARY_SECRET_KEY_VALUE_987654321';
$canaryPath = [42, 1337];
$canaryBadPath = [42, 1337, -1];
$canaryVendorErr = 'VENDOR_SECRET_STACK_DETAIL_XYZ';

// Explicit negative control: WITHOUT #[\SensitiveParameter], PHP under zend.exception_ignore_args=0 leaks BOTH
// the 11-char prefix 'xpub6CANARY' in getTraceAsString() (within default zend.exception_string_param_max_len=15)
// AND the full 38-byte $canaryKey verbatim in $e->getTrace()[0]['args'][0]!
$unredactedThrow = static function (string $key, array $path): never {
    throw new \RuntimeException('unredacted-negative-control');
};
$negLeakedPrefix = false;
$negLeakedFullRawArg = false;
$negLeakedPathArg = false;
try {
    $unredactedThrow($canaryKey, $canaryPath);
} catch (\RuntimeException $negEx) {
    $negTraceStr = $negEx->getTraceAsString();
    $negTraceArr = $negEx->getTrace();
    $negLeakedPrefix = str_contains($negTraceStr, 'xpub6CANARY');
    $negLeakedFullRawArg = ($negTraceArr[0]['args'][0] ?? null) === $canaryKey
        && strlen((string) ($negTraceArr[0]['args'][0] ?? '')) === 38;
    $negLeakedPathArg = ($negTraceArr[0]['args'][1] ?? null) === $canaryPath;
}
$check('area3_failures', '3.5-cp4-negative-control-unredacted-leaks-prefix-and-full-38B-key',
    $negLeakedPrefix && $negLeakedFullRawArg && $negLeakedPathArg
);

// Deep recursive scanner over $e->getTrace()[*]['args'] (skipping \SensitiveParameterValue instances!).
$valueContainsCanary = static function (mixed $node, array &$visited) use (&$valueContainsCanary, $canaryVendorErr): bool {
    if ($node instanceof \SensitiveParameterValue) {
        return false;
    }
    if (is_string($node)) {
        return str_contains($node, 'CANARY')
            || str_contains($node, '1337')
            || str_contains($node, $canaryVendorErr);
    }
    if (is_int($node)) {
        return $node === 1337;
    }
    if (is_array($node)) {
        foreach ($node as $k => $v) {
            if ($valueContainsCanary($k, $visited) || $valueContainsCanary($v, $visited)) {
                return true;
            }
        }
        return false;
    }
    if (is_object($node)) {
        $oid = spl_object_id($node);
        if (isset($visited[$oid])) {
            return false;
        }
        $visited[$oid] = true;
        if ($node instanceof \Throwable && $valueContainsCanary($node->getMessage(), $visited)) {
            return true;
        }
        foreach (get_object_vars($node) as $propVal) {
            if ($valueContainsCanary($propVal, $visited)) {
                return true;
            }
        }
        return false;
    }
    return false;
};

$traceArgsAreClean = static function (array $traceFrames) use ($valueContainsCanary): bool {
    $visited = [];
    foreach ($traceFrames as $frame) {
        if (!isset($frame['args']) || !is_array($frame['args'])) {
            continue;
        }
        if ($valueContainsCanary($frame['args'], $visited)) {
            return false;
        }
    }
    return true;
};

$assertTraceClean = static function (string $label, C6FailureReason $expectedReason, callable $fn) use (
    $check,
    $rejectsC6,
    $canaryVendorErr,
    $traceArgsAreClean,
): void {
    $e = $rejectsC6('area3_failures', "3.5-trace-clean-$label", $expectedReason, $fn);
    $trace = $e->getTraceAsString();
    $msg = $e->getMessage();
    $clean = !str_contains($msg, 'CANARY')
        && !str_contains($msg, '1337')
        && !str_contains($msg, $canaryVendorErr)
        && !str_contains($trace, 'xpub6CANARY')
        && !str_contains($trace, 'CANARY')
        && !str_contains($trace, '1337')
        && !str_contains($trace, $canaryVendorErr)
        && $traceArgsAreClean($e->getTrace())
        && $e->getPrevious() === null;
    $check('area3_failures', "3.5-no-canary-in-trace-or-raw-args-$label", $clean);
};

// Trigger faults across prelude, admission, derivation, point-outcome, and downstream provider layers with canaries!
$assertTraceClean('prelude-path-bad-coord', C6FailureReason::PATH_BOUNDS,
    static fn () => $m07Asm->derivePublic($canaryKey, $canaryBadPath, $mainnet, 'p2pkh'));
$assertTraceClean('prelude-unsupported-policy', C6FailureReason::UNSUPPORTED_INTENT,
    static fn () => $m07Asm->derivePublic($canaryKey, $canaryPath, $mainnet, 'p2tr'));

$admitSecretFaultAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'base58check' => new LabC6Base58CheckProvider(faultOnDecode: true, faultMessage: $canaryVendorErr),
    ])),
);
$assertTraceClean('admit-base58-decode-vendor-fault', C6FailureReason::PROVIDER_FAILURE,
    static fn () => $admitSecretFaultAsm->derivePublic($canaryKey, $canaryPath, $mainnet, 'p2pkh'));

$admitEccFaultAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'public-point-operations' => new LabC6PublicPointOperationsProvider(faultOnAdmit: true, faultMessage: $canaryVendorErr),
    ])),
);
$assertTraceClean('admit-ecc-vendor-fault', C6FailureReason::PROVIDER_FAILURE,
    static fn () => $admitEccFaultAsm->derivePublic($canaryKey, $canaryPath, $mainnet, 'p2pkh'));

$hmacSecretFaultAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'hmac-sha512' => new LabC6HmacSha512Provider(failOnCall: 1, faultMessage: $canaryVendorErr),
    ])),
);
$assertTraceClean('derive-hmac-vendor-fault-1A', C6FailureReason::PROVIDER_FAILURE,
    static fn () => $hmacSecretFaultAsm->derivePublic($canaryKey, $canaryPath, $mainnet, 'p2pkh'));

$encSecretFaultAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'segwit-v0-keyhash-encoder' => new LabC6SegwitV0EncoderProvider(faultOnEncode: true, faultMessage: $canaryVendorErr),
    ])),
);
$assertTraceClean('encode-segwit-vendor-fault-1A', C6FailureReason::PROVIDER_FAILURE,
    static fn () => $encSecretFaultAsm->derivePublic($canaryKey, $canaryPath, $mainnet, 'p2wpkh'));

foreach (['1B', '1C'] as $traceMode) {
    $modeFaultAsm = ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($c6ProviderEntriesM07([
            'hmac-sha512' => new LabC6HmacSha512Provider(failOnCall: 1, faultMessage: $canaryVendorErr),
        ])),
        $traceMode,
    );
    $assertTraceClean("derive-hmac-vendor-fault-$traceMode", C6FailureReason::PROVIDER_FAILURE,
        static fn () => $modeFaultAsm->derivePublic($canaryKey, $canaryPath, $mainnet, 'p2pkh'));
}

// Explicit CP-4 canary check for C6PointAdditionOutcome::finite()!
$assertTraceClean('point-addition-outcome-finite-canary-bytes', C6FailureReason::PROVIDER_FAILURE,
    static fn () => C6PointAdditionOutcome::finite("\x04" . 'CANARY_KEY_BYTES_1234567890123456'));

// =========================================================================
// BENCHMARKS — 10,000-op Runtime derivePublic() (1A vs 1B vs 1C)
//              & 1,000-op inspect() / inspectRoute() (2A vs 2B)
// =========================================================================

$runtimeBench = [];
$ops = 10000;
foreach (['p2pkh', 'p2sh-p2wpkh', 'p2wpkh'] as $policy) {
    $runtimeBench[$policy] = [];
    foreach (['1A', '1B', '1C'] as $mode) {
        $asm = $m07ByMode[$mode];
        // Warmup
        $warm = $asm->derivePublic('xpub-bench-key', [0, 1], $mainnet, $policy);
        $baseMem = memory_get_usage(false);
        $start = hrtime(true);
        $last = null;
        for ($i = 0; $i < $ops; ++$i) {
            $last = $asm->derivePublic('xpub-bench-key', [0, 1], $mainnet, $policy);
        }
        $elapsedNs = hrtime(true) - $start;
        $deltaMem = memory_get_usage(false) - $baseMem;
        $check('benchmark', "runtime-10k-$policy-$mode-consistent", $last instanceof C6PublicAddressResult && $last->address === $warm->address);
        $runtimeBench[$policy][$mode] = [
            'ops' => $ops,
            'total_us' => round($elapsedNs / 1000, 2),
            'ns_per_op' => round($elapsedNs / $ops, 1),
            'heap_delta_B' => $deltaMem,
        ];
    }
}

$inspectBench = [];
$inspectOps = 1000;
foreach ([
    '2A_readonly_dto' => static fn (): AssemblyInspectionView => $m07Asm->inspect(),
    '2B_detached_array' => static fn (): array => $m07Asm->inspectAsArray(),
    '2A_route_readonly_dto' => static fn (): RouteInspectionView => $m07Asm->inspectRoute('mainnet/p2sh-p2wpkh'),
    '2B_route_detached_array' => static fn (): array => $m07Asm->inspectRouteAsArray('mainnet/p2sh-p2wpkh'),
] as $label => $fn) {
    $fn();
    memory_reset_peak_usage();
    $baseMem = memory_get_usage(false);
    $one = $fn();
    $retained = memory_get_usage(false) - $baseMem;
    $peak = memory_get_peak_usage(false) - $baseMem;
    unset($one);

    $start = hrtime(true);
    for ($i = 0; $i < $inspectOps; ++$i) {
        $v = $fn();
        unset($v);
    }
    $elapsedNs = hrtime(true) - $start;
    $check('benchmark', "inspect-1k-$label-completed", $elapsedNs > 0 && $peak > 0);
    $inspectBench[$label] = [
        'ops' => $inspectOps,
        'us_per_op' => round($elapsedNs / ($inspectOps * 1000), 2),
        'single_call_peak_B' => $peak,
        'single_call_retained_B' => $retained,
    ];
}

echo json_encode([
    'php' => PHP_VERSION,
    'opcache_cli' => (bool) ini_get('opcache.enable_cli'),
    'zend_exception_ignore_args' => (bool) ini_get('zend.exception_ignore_args'),
    'probe' => 'c6-dispatch-inspection-failures',
    'checks_passed' => count($passed),
    'checks_by_area' => $counts,
    'runtime_derive_10k' => $runtimeBench,
    'inspection_1k' => $inspectBench,
], JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR), PHP_EOL;
