<?php
declare(strict_types=1);

namespace M05C6Lab;

use M05C2Lab\ProbeCapabilityNode;
use M05C2Lab\ProbeFieldProjection;
use M05C2Lab\ProbeOutputOrigin;
use M05C2Lab\ProbeRootInput;
use M05C2Lab\ProbeRootParameter;
use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C5Lab\AuditExecutionLog;
use M05C5Lab\CapabilityDouble;
use M05C5Lab\HmacSha512Provider;
use M05C5Lab\NetworkDefinitions;
use M05C5Lab\PlanProvenance;
use M05C5Lab\ProviderWiring;
use M05C5Lab\PublicPointOperationsProvider;
use M05C5Lab\QualificationCatalogue;
use M05C5Lab\Ripemd160Provider;
use M05C5Lab\Sha256Provider;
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

// 1.4d Private-constructor & sealed BoundRoutePlan blocks direct forgery vs negative control UncheckedRouteArrayPlan.
$check('area1_dispatch', '1.4d-bound-route-plan-private-constructor-blocks-forgery', (static function (): bool {
    try {
        new BoundRoutePlan();
    } catch (\Error $e) {
        return str_contains($e->getMessage(), 'private');
    }
    return false;
})());
$check('area1_dispatch', '1.4d-b3-no-public-fromVerifiedComponents-forgery-factory',
    !method_exists(BoundRoutePlan::class, 'fromVerifiedComponents')
);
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

// 2.5 NB2 regression: providers with private/protected $label MUST inspect cleanly via get_object_vars()
// without throwing \Error or leaking private/protected property values!
$privateLabelSha = new class () implements Sha256Provider {
    private string $label = 'secret-vendor';

    public function hash(#[\SensitiveParameter] string $bytes): string
    {
        return hash('sha256', $this->label . "\0" . $bytes, true);
    }
};
$protectedLabelRipe = new class () implements Ripemd160Provider {
    protected string $label = 'secret-protected';

    public function hash(#[\SensitiveParameter] string $bytes): string
    {
        return substr(hash('sha256', $this->label . "\0" . $bytes, true), 0, 20);
    }
};
$nb2Asm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'sha256' => $privateLabelSha,
        'ripemd160' => $protectedLabelRipe,
    ])),
);
$nb2Dto = $nb2Asm->inspect();
$nb2Arr = $nb2Asm->inspectAsArray();
$nb2ShaClass = get_class($privateLabelSha);
$nb2RipeClass = get_class($protectedLabelRipe);
$check('area2_inspection', '2.5-nb2-private-and-protected-provider-label-safe-no-error-no-leak',
    $nb2Dto->providerBindings['sha256'] === $nb2ShaClass
    && $nb2Arr['providerBindings']['sha256'] === $nb2ShaClass
    && $nb2Dto->providerBindings['ripemd160'] === $nb2RipeClass
    && $nb2Arr['providerBindings']['ripemd160'] === $nb2RipeClass
    && !str_contains($nb2Dto->providerBindings['sha256'], 'secret-vendor')
    && !str_contains($nb2Dto->providerBindings['ripemd160'], 'secret-protected')
    && $nb2Dto->routes['mainnet/p2pkh']->steps[2]->providerLabel === $nb2ShaClass
    && $nb2Dto->routes['mainnet/p2pkh']->steps[3]->providerLabel === $nb2RipeClass
);

// 2.6 Issue #70 (#7) regression: detachArrayDeep(), StepInspectionView, RouteInspectionView, and
// BoundRoutePlan::unoptedZeroNodeControl() MUST reject arbitrary objects (\stdClass) and resources
// (open or closed) with MALFORMED_INPUT, while still permitting readonly C2 origins on unoptedZeroNodeControl().
$openRes = fopen('php://memory', 'r');
$closedRes = fopen('php://memory', 'r');
if (is_resource($closedRes)) {
    fclose($closedRes);
}
foreach ([
    'stdClass-direct' => ['nested' => new \stdClass()],
    'stdClass-deep' => ['a' => ['b' => new \stdClass()]],
    'open-resource' => ['res' => $openRes],
    'closed-resource' => ['res' => $closedRes],
] as $badLbl => $badPayload) {
    $rejectsC6('area2_inspection', "2.6-issue70-7-stepDto-inputs-rejects-$badLbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => new StepInspectionView(0, ['s'], 'sha256', 'owned', null, null, [], [], null, ['bytes' => $badPayload], []));
    $rejectsC6('area2_inspection', "2.6-issue70-7-stepDto-parameters-rejects-$badLbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => new StepInspectionView(0, ['s'], 'sha256', 'owned', null, null, [], [], null, [], ['version' => $badPayload]));
    $rejectsC6('area2_inspection', "2.6-issue70-7-routeDto-exports-rejects-$badLbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => new RouteInspectionView('mainnet/p2pkh', 'mainnet', 'p2pkh', 'root', 'set', 'digest', [], [], ['result' => $badPayload]));
    $rejectsC6('area2_inspection', "2.6-issue70-7-unoptedZeroNodeControl-outputs-rejects-$badLbl", C6FailureReason::MALFORMED_INPUT,
        static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', ['address' => $badPayload], '1A'));
}
$rejectsC6('area2_inspection', '2.6-issue70-7-unoptedZeroNodeControl-direct-stdClass-rejected', C6FailureReason::MALFORMED_INPUT,
    static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', ['address' => new \stdClass()], '1A'));
$validProjControl = BoundRoutePlan::unoptedZeroNodeControl(
    $mainnet,
    'p2pkh',
    ['publicKey' => new ProbeFieldProjection(new ProbeRootInput('node'), 'publicKey')],
    '1A',
);
$check('area2_inspection', '2.6-issue70-7-unoptedZeroNodeControl-accepts-readonly-c2-origins',
    $validProjControl->outputs['publicKey'] instanceof ProbeFieldProjection
    && !$validProjControl->zeroNodeOptIn
);
// PR #72 blind-review Blocking fix: ProbeOutputOrigin & ProbeFieldProjection deep validation & `&`-alias rebuild across 1A/1B/1C!
foreach (['1A', '1B', '1C'] as $unoptedMode) {
    foreach ([
        'origin-stdClass' => new ProbeOutputOrigin([new \stdClass()], 'out'),
        'origin-resource' => new ProbeOutputOrigin([$openRes], 'out'),
        'origin-nested-array' => new ProbeOutputOrigin([['a']], 'out'),
        'origin-empty-path' => new ProbeOutputOrigin([], 'out'),
        'projection-origin-stdClass' => new ProbeFieldProjection(new ProbeOutputOrigin([new \stdClass()], 'out'), 'f'),
        'projection-raw-array-from' => new ProbeFieldProjection(['raw'], 'f'),
    ] as $originLbl => $badOrigin) {
        $rejectsC6('area2_inspection', "2.6-pr72-unoptedZeroNodeControl-$unoptedMode-rejects-$originLbl", C6FailureReason::MALFORMED_INPUT,
            static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', ['address' => $badOrigin], $unoptedMode));
    }
}
foreach (['1A', '1C'] as $detachMode) {
    $aliasedSeg = 'orig-step';
    $aliasedOrigin = new ProbeOutputOrigin([&$aliasedSeg], 'out');
    $aliasedProj = new ProbeFieldProjection(new ProbeOutputOrigin([&$aliasedSeg], 'out'), 'f');
    $detachedPlan = BoundRoutePlan::unoptedZeroNodeControl(
        $mainnet,
        'p2pkh',
        ['address' => $aliasedOrigin, 'proj' => $aliasedProj],
        $detachMode,
    );
    $aliasedSeg = 'TAMPERED';
    $check('area2_inspection', "2.6-pr72-unoptedZeroNodeControl-$detachMode-detaches-ProbeOutputOrigin-path-ref",
        $detachedPlan->outputs['address'] instanceof ProbeOutputOrigin
        && $detachedPlan->outputs['address'] !== $aliasedOrigin
        && $detachedPlan->outputs['address']->path === ['orig-step']
        && $detachedPlan->outputs['proj'] instanceof ProbeFieldProjection
        && $detachedPlan->outputs['proj']->from instanceof ProbeOutputOrigin
        && $detachedPlan->outputs['proj']->from->path === ['orig-step']
    );
}
// PR #72 Round 2 NB #4: 1B compiles 0 nodes, so ProbeOutputOrigin exports are rejected at compileBinding()
// with owned INTERNAL_FAILURE (never raw \Error), while ProbeRootInput origins remain constructible in 1B
// and stay deep-detached from caller `&` aliases in both the plan outputs and compiled bindings.
$nb4ExOrigin = $rejectsC6('area2_inspection', '2.6-r2-nb4-1B-ProbeOutputOrigin-rejected-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', ['address' => new ProbeOutputOrigin(['s'], 'out')], '1B'));
$rejectsC6('area2_inspection', '2.6-r2-nb4-1B-ProbeFieldProjection-of-OutputOrigin-rejected-internal-failure', C6FailureReason::INTERNAL_FAILURE,
    static fn () => BoundRoutePlan::unoptedZeroNodeControl(
        $mainnet,
        'p2pkh',
        ['publicKey' => new ProbeFieldProjection(new ProbeOutputOrigin(['s'], 'node'), 'publicKey')],
        '1B',
    ));
$check('area2_inspection', '2.6-r2-nb4-1B-ProbeOutputOrigin-owned-exception-no-raw-error',
    get_class($nb4ExOrigin) === C6PrimitivesException::class
    && $nb4ExOrigin->reason === C6FailureReason::INTERNAL_FAILURE
    && $nb4ExOrigin->getMessage() === 'internal_failure'
    && $nb4ExOrigin->getCode() === 0
    && $nb4ExOrigin->getPrevious() === null
    && $nb4ExOrigin->setupDetail === null
);

$nb4AliasOrigin = new ProbeRootInput('left');
$nb4AliasParamOrigin = new ProbeRootParameter('network', 'mainnet');
$nb4OutputsAlias = [
    'address' => &$nb4AliasOrigin,
    'net' => &$nb4AliasParamOrigin,
];
$nb4Plan1B = BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', $nb4OutputsAlias, '1B');
$nb4AliasOrigin = new ProbeRootInput('TAMPERED');
$nb4AliasParamOrigin = new ProbeRootParameter('TAMPERED', 'TAMPERED');
$nb4OutputsAlias['net'] = 'TAMPERED';
$check('area2_inspection', '2.6-r2-nb4-1B-constructible-ProbeRootInput-outputs-alias-detached',
    $nb4Plan1B->zeroNodeOptIn === false
    && $nb4Plan1B->nodes === []
    && $nb4Plan1B->outputs['address'] instanceof ProbeRootInput
    && $nb4Plan1B->outputs['address']->port === 'left'
    && $nb4Plan1B->outputs['net'] instanceof ProbeRootParameter
    && $nb4Plan1B->outputs['net']->port === 'network'
);
$nb4Exports1B = $nb4Plan1B->compiledPlan?->exports ?? [];
$check('area2_inspection', '2.6-r2-nb4-1B-constructible-origin-compiled-bindings-detached',
    isset($nb4Exports1B['address'], $nb4Exports1B['net'])
    && $nb4Exports1B['address'] instanceof CompiledBinding
    && $nb4Exports1B['address']->kind === CompiledBinding::SOURCE_ROOT_INPUT
    && $nb4Exports1B['address']->sourceRef === 'left'
    && $nb4Exports1B['net'] instanceof CompiledBinding
    && $nb4Exports1B['net']->sourceRef === 'network'
);
unset($nb4ExOrigin, $nb4AliasOrigin, $nb4AliasParamOrigin, $nb4OutputsAlias, $nb4Plan1B, $nb4Exports1B);

// Issue #74 M-2: strict cross-mode 1A/1B/1C parity & complete C2 origin validation on unoptedZeroNodeControl()
$m2InvalidOutputMaps = [
    'bare-string-scalar' => ['x' => 'scalar'],
    'bare-int-scalar' => ['x' => 42],
    'bare-bool-scalar' => ['x' => true],
    'bare-null-scalar' => ['x' => null],
    'nested-raw-array' => ['x' => ['k' => 'v']],
    'empty-raw-array' => ['x' => []],
    'int-output-key' => [0 => new ProbeRootInput('a')],
    'empty-output-key' => ['' => new ProbeRootInput('a')],
    'nul-output-key' => ["a\0b" => new ProbeRootInput('a')],
    'empty-root-input-port' => ['x' => new ProbeRootInput('')],
    'nul-root-input-port' => ['x' => new ProbeRootInput("a\0b")],
    'empty-root-param-port' => ['x' => new ProbeRootParameter('', 'mainnet')],
    'empty-root-param-context' => ['x' => new ProbeRootParameter('network', '')],
    'nul-root-param-context' => ['x' => new ProbeRootParameter('network', "main\0net")],
    'empty-output-origin-port' => ['x' => new ProbeOutputOrigin(['s'], '')],
    'nul-output-origin-port' => ['x' => new ProbeOutputOrigin(['s'], "out\0")],
    'empty-projection-field' => ['x' => new ProbeFieldProjection(new ProbeRootInput('node'), '')],
    'nul-projection-field' => ['x' => new ProbeFieldProjection(new ProbeRootInput('node'), "pub\0Key")],
    'nested-double-projection' => ['x' => new ProbeFieldProjection(new ProbeFieldProjection(new ProbeRootInput('node'), 'a'), 'b')],
    'projection-of-empty-root-input' => ['x' => new ProbeFieldProjection(new ProbeRootInput(''), 'publicKey')],
    'projection-of-empty-root-param-ctx' => ['x' => new ProbeFieldProjection(new ProbeRootParameter('network', ''), 'p2pkhVersion')],
    'projection-of-empty-output-origin-port' => ['x' => new ProbeFieldProjection(new ProbeOutputOrigin(['s'], ''), 'publicKey')],
];
foreach (['1A', '1B', '1C'] as $m2Mode) {
    foreach ($m2InvalidOutputMaps as $m2Lbl => $m2BadMap) {
        $rejectsC6('area2_inspection', "2.6-issue74-m2-unoptedZeroNodeControl-$m2Mode-rejects-$m2Lbl", C6FailureReason::MALFORMED_INPUT,
            static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', $m2BadMap, $m2Mode));
    }
    $origIn = new ProbeRootInput('left');
    $origParam = new ProbeRootParameter('network', 'mainnet');
    $origProj = new ProbeFieldProjection($origIn, 'publicKey');
    $m2RebuiltPlan = BoundRoutePlan::unoptedZeroNodeControl(
        $mainnet,
        'p2pkh',
        ['in' => $origIn, 'param' => $origParam, 'proj' => $origProj],
        $m2Mode,
    );
    $check('area2_inspection', "2.6-issue74-m2-unoptedZeroNodeControl-$m2Mode-rebuilds-all-valid-origins-by-value",
        $m2RebuiltPlan->outputs['in'] instanceof ProbeRootInput
        && $m2RebuiltPlan->outputs['in'] !== $origIn
        && $m2RebuiltPlan->outputs['in']->port === 'left'
        && $m2RebuiltPlan->outputs['param'] instanceof ProbeRootParameter
        && $m2RebuiltPlan->outputs['param'] !== $origParam
        && $m2RebuiltPlan->outputs['param']->port === 'network'
        && $m2RebuiltPlan->outputs['param']->context === 'mainnet'
        && $m2RebuiltPlan->outputs['proj'] instanceof ProbeFieldProjection
        && $m2RebuiltPlan->outputs['proj'] !== $origProj
        && $m2RebuiltPlan->outputs['proj']->from instanceof ProbeRootInput
        && $m2RebuiltPlan->outputs['proj']->from !== $origIn
        && $m2RebuiltPlan->outputs['proj']->field === 'publicKey'
    );
}
unset($m2InvalidOutputMaps, $origIn, $origParam, $origProj, $m2RebuiltPlan);

if (is_resource($openRes)) {
    fclose($openRes);
}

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

// NB1 regression: a broken legacy PublicPointOperationsProvider (not implementing C6OutcomePublicPointOperationsProvider)
// returning '' from addScalar() MUST throw PROVIDER_FAILURE, NEVER INVALID_CHILD!
$brokenLegacyPointOps = new class () implements PublicPointOperationsProvider {
    public function admit(string $compressed): string
    {
        return $compressed;
    }

    public function addScalar(string $compressed, string $tweak): string
    {
        return '';
    }
};
$brokenLegacyAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'public-point-operations' => $brokenLegacyPointOps,
    ])),
);
$rejectsC6('area3_failures', '3.2-nb1-legacy-empty-addScalar-returns-provider-failure-not-invalid-child', C6FailureReason::PROVIDER_FAILURE,
    static fn () => $brokenLegacyAsm->derivePublic('xpub-legacy-empty', [0], $mainnet, 'p2pkh'));

// B1 & NB1 (R2) regressions: exact BIP-32 I_L >= n pre-ECC guard & post-infinity parent fingerprint ordering!
$b1Ir = str_repeat("\x22", 32);
$b1SecpNMinus1 = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xba\xae\xdc\xe6\xaf\x48\xa0\x3b\xbf\xd2\x5e\x8c\xd0\x36\x41\x40";
$b1SecpNPlus1 = "\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xba\xae\xdc\xe6\xaf\x48\xa0\x3b\xbf\xd2\x5e\x8c\xd0\x36\x41\x42";
$b1AllFf = str_repeat("\xff", 32);

$makeFixedHmac = static function (array $outputsByCall): HmacSha512Provider {
    return new class ($outputsByCall) implements HmacSha512Provider {
        private int $calls = 0;
        /** @param list<string> $outputsByCall */
        public function __construct(private readonly array $outputsByCall) {}
        public function mac(#[\SensitiveParameter] string $key, #[\SensitiveParameter] string $data): string
        {
            $idx = $this->calls++;
            return $this->outputsByCall[$idx] ?? $this->outputsByCall[count($this->outputsByCall) - 1];
        }
    };
};

foreach ([
    'il-equals-n' => C6_SECP256K1_N_BIN,
    'il-n-plus-1' => $b1SecpNPlus1,
    'il-all-0xff' => $b1AllFf,
] as $b1Label => $badIl) {
    $b1Ecc = new LabC6PublicPointOperationsProvider();
    $b1Sha = new LabC6Sha256Provider();
    $b1Ripe = new LabC6Ripemd160Provider();
    $b1Asm = ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($c6ProviderEntriesM07([
            'hmac-sha512' => $makeFixedHmac([$badIl . $b1Ir]),
            'public-point-operations' => $b1Ecc,
            'sha256' => $b1Sha,
            'ripemd160' => $b1Ripe,
        ])),
    );
    $rejectsC6('area3_failures', "3.2-b1-$b1Label-invalid-child", C6FailureReason::INVALID_CHILD,
        static fn () => $b1Asm->derivePublic('xpub-b1-test', [0], $mainnet, 'p2pkh'));
    $check('area3_failures', "3.2-b1-$b1Label-zero-ecc-and-hash-calls",
        $b1Ecc->addScalarCallCount() === 0
        && $b1Sha->callCount() === 0
        && $b1Ripe->callCount() === 0
    );
}

// B1 multi-hop: hop 1 valid (n-1), hop 2 invalid (n) -> INVALID_CHILD after 1 ECC call and 0 fingerprint hashes!
$b1MultiEcc = new LabC6PublicPointOperationsProvider();
$b1MultiSha = new LabC6Sha256Provider();
$b1MultiAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'hmac-sha512' => $makeFixedHmac([$b1SecpNMinus1 . $b1Ir, C6_SECP256K1_N_BIN . $b1Ir]),
        'public-point-operations' => $b1MultiEcc,
        'sha256' => $b1MultiSha,
    ])),
);
$rejectsC6('area3_failures', '3.2-b1-multihop-hop2-il-equals-n-invalid-child', C6FailureReason::INVALID_CHILD,
    static fn () => $b1MultiAsm->derivePublic('xpub-b1-multihop', [0, 1], $mainnet, 'p2pkh'));
$check('area3_failures', '3.2-b1-multihop-hop2-one-ecc-zero-sha-calls',
    $b1MultiEcc->addScalarCallCount() === 1 && $b1MultiSha->callCount() === 0
);

// B1 valid boundary: I_L = n - 1 (just below n) MUST succeed!
$b1ValidEcc = new LabC6PublicPointOperationsProvider();
$b1ValidSha = new LabC6Sha256Provider();
$b1ValidAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'hmac-sha512' => $makeFixedHmac([$b1SecpNMinus1 . $b1Ir]),
        'public-point-operations' => $b1ValidEcc,
        'sha256' => $b1ValidSha,
    ])),
);
$b1ValidRes = $b1ValidAsm->derivePublic('xpub-b1-n-minus-1', [0], $mainnet, 'p2pkh');
$check('area3_failures', '3.2-b1-valid-il-n-minus-1-succeeds',
    $b1ValidRes instanceof C6PublicAddressResult
    && str_starts_with($b1ValidRes->address, 'b58:00')
    && $b1ValidEcc->addScalarCallCount() === 1
    && $b1ValidSha->callCount() === 2
);

// NB1 (R2) compound test: returnInfinityOnCall: 1 + LabC6Sha256Provider(failOnCall: 1)
// MUST throw INVALID_CHILD (NOT PROVIDER_FAILURE) with sha256->callCount() === 0!
$nb1InfEcc = new LabC6PublicPointOperationsProvider(returnInfinityOnCall: 1);
$nb1FailSha = new LabC6Sha256Provider(failOnCall: 1);
$nb1CompoundAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'public-point-operations' => $nb1InfEcc,
        'sha256' => $nb1FailSha,
    ])),
);
$rejectsC6('area3_failures', '3.2-nb1-infinity-with-failing-sha256-throws-invalid-child-not-provider-failure', C6FailureReason::INVALID_CHILD,
    static fn () => $nb1CompoundAsm->derivePublic('xpub-nb1-compound', [0], $mainnet, 'p2pkh'));
$check('area3_failures', '3.2-nb1-infinity-zero-sha256-calls-before-confirmed-finite',
    $nb1InfEcc->addScalarCallCount() === 1 && $nb1FailSha->callCount() === 0
);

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
    'CompiledBinding' => new CompiledBinding('bytes', CompiledBinding::SOURCE_ROOT_INPUT, 'bytes'),
    'CompiledStep' => new CompiledStep(0, CapabilityOp::SHA256, 'sha256', 'digest', [], [], ['sha']),
    'CompiledRoutePlan' => CompiledRoutePlan::compile([], []),
    'ClosureRoutePipeline' => ClosureRoutePipeline::compile([], []),
    'BoundRoutePlan' => BoundRoutePlan::unoptedZeroNodeControl(
        $mainnet,
        'p2pkh',
        [],
        '1A',
    ),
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
// Exact 78B length -> Stage 2 (depth=0 metadata) -> Stage 3 (public-version eligibility across ALL admitted
// assembly networks) -> Stage 4a (point validity + identity) -> Stage 4b (intent compatibility).
$mainnetVersions = $mainnet->versionsByPolicy();
$testnetVersions = $testnet->versionsByPolicy();
$xpubHex = $mainnetVersions['p2pkh'];
$ypubHex = $mainnetVersions['p2sh-p2wpkh'];
$tpubHex = $testnetVersions['p2pkh'];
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
    'k-tpub-validpt' => $make78B($tpubHex, 1, "\x01\x02\x03\x04", 0, $validPt02),
    'k-xpub-badpt04' => $make78B($xpubHex, 1, "\x01\x02\x03\x04", 0, $badPt04),
    'k-len-77B' => substr($make78B($xpubHex, 1, "\x01\x02\x03\x04", 0, $validPt02), 0, 77),
    'k-len-79B' => $make78B($xpubHex, 1, "\x01\x02\x03\x04", 0, $validPt02) . "\x00",
];
$cp5Wiring = ProviderWiring::forM07($c6ProviderEntriesM07([
    'base58check' => new LabC6Base58CheckProvider(decodePayloadMap: $cp5Payloads),
]));
$cp5Asm = ShippedAssemblyV6::buildShipped($cp5Wiring);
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

// B1 regressions: cross-network admitted versions, strict non-78B rejection, and admitPublicPoint() identity check!
foreach (['1A', '1B', '1C'] as $cp5Mode) {
    $cp5ModeAsm = ShippedAssemblyV6::buildShipped($cp5Wiring, $cp5Mode);
    $rejectsC6('area3_failures', "3.4b-b1-cross-network-tpub-on-mainnet-p2pkh-incompatible-intent-$cp5Mode", C6FailureReason::INCOMPATIBLE_INTENT,
        static fn () => $cp5ModeAsm->derivePublic('k-tpub-validpt', [0], $mainnet, 'p2pkh'));
    $rejectsC6('area3_failures', "3.4b-b1-cross-network-xpub-bad-point-0x04-on-testnet-p2pkh-malformed-input-$cp5Mode", C6FailureReason::MALFORMED_INPUT,
        static fn () => $cp5ModeAsm->derivePublic('k-xpub-badpt04', [0], $testnet, 'p2pkh'));
}
$rejectsC6('area3_failures', '3.4b-b1-77-byte-payload-malformed-input', C6FailureReason::MALFORMED_INPUT,
    static fn () => $cp5Asm->derivePublic('k-len-77B', [0], $mainnet, 'p2pkh'));
$rejectsC6('area3_failures', '3.4b-b1-79-byte-payload-malformed-input', C6FailureReason::MALFORMED_INPUT,
    static fn () => $cp5Asm->derivePublic('k-len-79B', [0], $mainnet, 'p2pkh'));

$shortGarbageAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'base58check' => new LabC6Base58CheckProvider(badDecodeReturn: 'short-garbage'),
    ])),
);
$rejectsC6('area3_failures', '3.4b-b1-short-garbage-decode-malformed-input', C6FailureReason::MALFORMED_INPUT,
    static fn () => $shortGarbageAsm->derivePublic('xpub-short-garbage', [0], $mainnet, 'p2pkh'));

$badAdmitIdentityPoint = "\x02" . str_repeat("\x99", 32);
$badAdmit78BAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'base58check' => new LabC6Base58CheckProvider(decodePayloadMap: $cp5Payloads),
        'public-point-operations' => new LabC6PublicPointOperationsProvider(badAdmitReturn: $badAdmitIdentityPoint),
    ])),
);
$rejectsC6('area3_failures', '3.4b-b1-admit-identity-violation-78B-provider-failure', C6FailureReason::PROVIDER_FAILURE,
    static fn () => $badAdmit78BAsm->derivePublic('k-xpub-valid-depth0', [0], $mainnet, 'p2pkh'));

$badAdmitLabDoubleAsm = ShippedAssemblyV6::buildShipped(
    ProviderWiring::forM07($c6ProviderEntriesM07([
        'public-point-operations' => new LabC6PublicPointOperationsProvider(badAdmitReturn: $badAdmitIdentityPoint),
    ])),
);
$rejectsC6('area3_failures', '3.4b-b1-admit-identity-violation-decoded-lab-double-provider-failure', C6FailureReason::PROVIDER_FAILURE,
    static fn () => $badAdmitLabDoubleAsm->derivePublic('xpub-admit-identity-check', [0], $mainnet, 'p2pkh'));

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

// Deep recursive scanner over $e->getTrace()[*]['args'] inspecting BOTH get_object_vars()
// AND (array) $node (exposing private/protected object properties in PHP) while skipping \SensitiveParameterValue!
$extraCanaryNeedles = [];
$valueContainsCanary = static function (mixed $node, array &$visited) use (&$valueContainsCanary, $canaryVendorErr, &$extraCanaryNeedles): bool {
    if ($node instanceof \SensitiveParameterValue) {
        return false;
    }
    if (is_string($node)) {
        if (str_contains($node, 'CANARY')
            || str_contains($node, 'SHIPPED_CANARY')
            || str_contains($node, '1337')
            || str_contains($node, $canaryVendorErr)
        ) {
            return true;
        }
        foreach ($extraCanaryNeedles as $needle) {
            if ($needle !== '' && str_contains($node, $needle)) {
                return true;
            }
        }
        return false;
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
        foreach ((array) $node as $propKey => $propVal) {
            if ($valueContainsCanary($propKey, $visited) || $valueContainsCanary($propVal, $visited)) {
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

$assertTraceClean = static function (string $label, C6FailureReason $expectedReason, callable $fn, #[\SensitiveParameter] array $needles = []) use (
    $check,
    $rejectsC6,
    $canaryVendorErr,
    $traceArgsAreClean,
    &$extraCanaryNeedles,
): C6PrimitivesException {
    $e = $rejectsC6('area3_failures', "3.5-trace-clean-$label", $expectedReason, $fn);
    $trace = $e->getTraceAsString();
    $msg = $e->getMessage();
    $prevNeedles = $extraCanaryNeedles;
    $extraCanaryNeedles = $needles;
    $extraClean = true;
    foreach ($needles as $needle) {
        if ($needle !== '' && (str_contains($msg, $needle) || str_contains($trace, $needle))) {
            $extraClean = false;
            break;
        }
    }
    $rawArgsClean = $traceArgsAreClean($e->getTrace());
    $extraCanaryNeedles = $prevNeedles;
    $clean = $extraClean
        && !str_contains($msg, 'CANARY')
        && !str_contains($msg, 'SHIPPED_CANARY')
        && !str_contains($msg, '1337')
        && !str_contains($msg, $canaryVendorErr)
        && !str_contains($trace, 'xpub6CANARY')
        && !str_contains($trace, 'xpub6SHIPPED')
        && !str_contains($trace, 'SHIPPED_CANARY')
        && !str_contains($trace, 'CANARY')
        && !str_contains($trace, '1337')
        && !str_contains($trace, $canaryVendorErr)
        && $rawArgsClean
        && $e->getPrevious() === null;
    $check('area3_failures', "3.5-no-canary-in-trace-or-raw-args-$label", $clean);
    return $e;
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

// B2 CP-4 regressions:
// 1) ShippedAssemblyV6::derivePublic() (1A, 1B, 1C) with badAddScalarReturn -> PROVIDER_FAILURE,
//    zero SHIPPED_CANARY / CANARY / tweak / path / inner addScalarOutcome frame in trace or raw args!
$shippedCanaryKey = 'xpub6SHIPPED_CANARY_KEY_987654321';
$expectedShippedPubKey = "\x02" . substr(str_pad($shippedCanaryKey, 32, "\x00"), 0, 32);
$expectedShippedTweak = substr(
    (new LabC6HmacSha512Provider())->mac(str_repeat("\x11", 32), $expectedShippedPubKey . pack('N', $canaryPath[0])),
    0,
    32,
);
foreach (['1A', '1B', '1C'] as $b2Mode) {
    $badAddScalarAsm = ShippedAssemblyV6::buildShipped(
        ProviderWiring::forM07($c6ProviderEntriesM07([
            'public-point-operations' => new LabC6PublicPointOperationsProvider(badAddScalarReturn: "\x04bad"),
        ])),
        $b2Mode,
    );
    $b2Ex = $assertTraceClean(
        "b2-shipped-badAddScalarReturn-$b2Mode",
        C6FailureReason::PROVIDER_FAILURE,
        static fn () => $badAddScalarAsm->derivePublic($shippedCanaryKey, $canaryPath, $mainnet, 'p2pkh'),
        [$expectedShippedPubKey, $expectedShippedTweak],
    );
    $b2TraceFns = array_column($b2Ex->getTrace(), 'function');
    $check('area3_failures', "3.5-b2-no-inner-addScalarOutcome-frame-$b2Mode",
        !in_array('addScalarOutcome', $b2TraceFns, true) && !in_array('finite', $b2TraceFns, true)
    );
}

// 2) QualificationAssemblyV6::derivePublic() (1A, 1B, 1C) with a Tier-2 CapabilityDouble throwing
//    C6PrimitivesException(INTERNAL_FAILURE) directly -> INTERNAL_FAILURE, zero CANARY / 1337 / double frame!
$tier2DirectThrowDouble = new CapabilityDouble('ckd-public-path', 'b2-tier2-direct-c6-throw', static function (array $ctx): never {
    C6PointAdditionOutcome::confirmedInfinity()->compressedPublicKey();
    throw new \LogicException('unreachable');
});
foreach (['1A', '1B', '1C'] as $b2Mode) {
    $tier2Asm = QualificationAssemblyV6::build($signetCat, $wiringM07, [$tier2DirectThrowDouble], $b2Mode);
    $b2Tier2Ex = $assertTraceClean(
        "b2-tier2-double-direct-c6-exception-$b2Mode",
        C6FailureReason::INTERNAL_FAILURE,
        static fn () => $tier2Asm->derivePublic($canaryKey, $canaryPath, $mainnet, 'p2pkh'),
    );
    $b2Tier2Fns = array_column($b2Tier2Ex->getTrace(), 'function');
    $check('area3_failures', "3.5-b2-no-inner-tier2-double-frame-$b2Mode",
        !in_array('compressedPublicKey', $b2Tier2Fns, true)
    );
}

// 3) Issue #70 (#5b) regressions: #[\SensitiveParameter] coverage on $rootParams, $parameters, and $address!
$canaryParamSecret = 'CANARY_ROOT_PARAM_SECRET_70_5B';
$canaryParamNode = new ProbeCapabilityNode(
    ['p'],
    'p2pkh-payload',
    ['keyHash' => new ProbeRootInput('keyHash')],
    ['version' => new ProbeRootParameter('secretParam', 'mainnet')],
);
$issue70ParamEx = $assertTraceClean(
    'issue70-5b-executeRawPlan-rootParams-and-parameters',
    C6FailureReason::INTERNAL_FAILURE,
    static fn () => DirectNodeFrameExecutor::executeRawPlan(
        [$canaryParamNode],
        ['payload' => new ProbeOutputOrigin(['p'], 'payload')],
        false,
        ['keyHash' => str_repeat("\xaa", 20)],
        ['secretParam' => $canaryParamSecret],
        $wiringM07,
        [],
        $mainnet,
        'p2pkh',
    ),
    [$canaryParamSecret],
);
$issue70ParamTraceJson = json_encode($issue70ParamEx->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR);
$check('area3_failures', '3.5-issue70-5b-executeRawPlan-trace-json-zero-canary',
    is_string($issue70ParamTraceJson) && !str_contains($issue70ParamTraceJson, $canaryParamSecret)
);

$canarySynthAddr = 'CANARY_SYNTH_ADDRESS_SECRET_70_5B';
$issue70SynthEx = $assertTraceClean(
    'issue70-5b-executeSyntheticRoute-address',
    C6FailureReason::UNSUPPORTED_INTENT,
    static fn () => $synthAsm1A->executeSyntheticRoute($syntheticNet, 'no-such-policy', $canarySynthAddr),
    [$canarySynthAddr],
);
$issue70SynthTraceJson = json_encode($issue70SynthEx->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR);
$check('area3_failures', '3.5-issue70-5b-executeSyntheticRoute-trace-json-zero-canary',
    is_string($issue70SynthTraceJson) && !str_contains($issue70SynthTraceJson, $canarySynthAddr)
);

$hasSensitiveAttr = static function (\ReflectionFunctionAbstract $fn, string $paramName): bool {
    foreach ($fn->getParameters() as $param) {
        if ($param->getName() === $paramName) {
            return $param->getAttributes(\SensitiveParameter::class) !== [];
        }
    }
    return false;
};
$reflectionTargets5b = [
    'DirectNodeFrameExecutor::execute#rootParams' => [new \ReflectionMethod(DirectNodeFrameExecutor::class, 'execute'), 'rootParams'],
    'DirectNodeFrameExecutor::executeRawPlan#rootParams' => [new \ReflectionMethod(DirectNodeFrameExecutor::class, 'executeRawPlan'), 'rootParams'],
    'DirectNodeFrameExecutor::readOrigin#rootParams' => [new \ReflectionMethod(DirectNodeFrameExecutor::class, 'readOrigin'), 'rootParams'],
    'SlotCompiledExecutor::execute#rootParams' => [new \ReflectionMethod(SlotCompiledExecutor::class, 'execute'), 'rootParams'],
    'SlotCompiledExecutor::readBinding#rootParams' => [new \ReflectionMethod(SlotCompiledExecutor::class, 'readBinding'), 'rootParams'],
    'ClosurePipelineExecutor::execute#rootParams' => [new \ReflectionMethod(ClosurePipelineExecutor::class, 'execute'), 'rootParams'],
    'CompactSlotLoweringControl::executeTuplePlan#rootParams' => [new \ReflectionMethod(CompactSlotLoweringControl::class, 'executeTuplePlan'), 'rootParams'],
    'CompactSlotLoweringControl::readTupleBinding#rootParams' => [new \ReflectionMethod(CompactSlotLoweringControl::class, 'readTupleBinding'), 'rootParams'],
    'UncheckedRouteArrayPlan::invokeDirect#rootParams' => [new \ReflectionMethod(UncheckedRouteArrayPlan::class, 'invokeDirect'), 'rootParams'],
    'dispatchBoundRoutePlan#rootParams' => [new \ReflectionFunction(__NAMESPACE__ . '\\dispatchBoundRoutePlan'), 'rootParams'],
    'ZeroNodeDispatchGate::dispatch#rootParams' => [new \ReflectionMethod(ZeroNodeDispatchGate::class, 'dispatch'), 'rootParams'],
    'invokeCapabilityStep#parameters' => [new \ReflectionFunction(__NAMESPACE__ . '\\invokeCapabilityStep'), 'parameters'],
    'QualificationAssemblyV6::executeSyntheticRoute#address' => [new \ReflectionMethod(QualificationAssemblyV6::class, 'executeSyntheticRoute'), 'address'],
    'C6PublicAddressResult::__construct#address' => [new \ReflectionMethod(C6PublicAddressResult::class, '__construct'), 'address'],
    'detachArrayDeep#input' => [new \ReflectionFunction(__NAMESPACE__ . '\\detachArrayDeep'), 'input'],
    'detachUnoptedControlOutputs#input' => [new \ReflectionFunction(__NAMESPACE__ . '\\detachUnoptedControlOutputs'), 'input'],
    'StepInspectionView::__construct#inputs' => [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'inputs'],
    'StepInspectionView::__construct#parameters' => [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'parameters'],
    'RouteInspectionView::__construct#exports' => [new \ReflectionMethod(RouteInspectionView::class, '__construct'), 'exports'],
    'BoundRoutePlan::unoptedZeroNodeControl#outputs' => [new \ReflectionMethod(BoundRoutePlan::class, 'unoptedZeroNodeControl'), 'outputs'],
    // PR #72 Round 2 Blocking #1 + NB #2 transitive/sibling #[\SensitiveParameter] coverage
    'detachImmutableC2Origin#value' => [new \ReflectionFunction(__NAMESPACE__ . '\\detachImmutableC2Origin'), 'value'],
    'validateExecutionMode#executionMode' => [new \ReflectionFunction(__NAMESPACE__ . '\\validateExecutionMode'), 'executionMode'],
    'validateAndIndexTargets#targets' => [new \ReflectionFunction(__NAMESPACE__ . '\\validateAndIndexTargets'), 'targets'],
    'enforceExpansionLimits#normalizedTargets' => [new \ReflectionFunction(__NAMESPACE__ . '\\enforceExpansionLimits'), 'normalizedTargets'],
    'expandFlowWithLimits#source' => [new \ReflectionFunction(__NAMESPACE__ . '\\expandFlowWithLimits'), 'source'],
    'expandFlowWithLimits#targets' => [new \ReflectionFunction(__NAMESPACE__ . '\\expandFlowWithLimits'), 'targets'],
    'ZeroNodeDispatchGate::buildUnoptedZeroNodePlanForControl#outputs' => [new \ReflectionMethod(ZeroNodeDispatchGate::class, 'buildUnoptedZeroNodePlanForControl'), 'outputs'],
    'ZeroNodeDispatchGate::buildUnoptedZeroNodePlanForControl#policy' => [new \ReflectionMethod(ZeroNodeDispatchGate::class, 'buildUnoptedZeroNodePlanForControl'), 'policy'],
    'ZeroNodeDispatchGate::buildOptInZeroNodePlan#normalizedFlows' => [new \ReflectionMethod(ZeroNodeDispatchGate::class, 'buildOptInZeroNodePlan'), 'normalizedFlows'],
    'ZeroNodeDispatchGate::buildOptInZeroNodePlan#targets' => [new \ReflectionMethod(ZeroNodeDispatchGate::class, 'buildOptInZeroNodePlan'), 'targets'],
    'BoundRoutePlan::fromVerifiedZeroNodeOptIn#normalizedFlows' => [new \ReflectionMethod(BoundRoutePlan::class, 'fromVerifiedZeroNodeOptIn'), 'normalizedFlows'],
    'BoundRoutePlan::fromVerifiedCustomRoute#normalizedFlows' => [new \ReflectionMethod(BoundRoutePlan::class, 'fromVerifiedCustomRoute'), 'normalizedFlows'],
    'CompiledRoutePlan::compile#outputs' => [new \ReflectionMethod(CompiledRoutePlan::class, 'compile'), 'outputs'],
    'CompiledRoutePlan::compileBinding#origin' => [new \ReflectionMethod(CompiledRoutePlan::class, 'compileBinding'), 'origin'],
    'ClosureRoutePipeline::compile#outputs' => [new \ReflectionMethod(ClosureRoutePipeline::class, 'compile'), 'outputs'],
    'ClosureRoutePipeline::buildOriginResolver#origin' => [new \ReflectionMethod(ClosureRoutePipeline::class, 'buildOriginResolver'), 'origin'],
    'invokeCapabilityStep#at' => [new \ReflectionFunction(__NAMESPACE__ . '\\invokeCapabilityStep'), 'at'],
    'DirectNodeFrameExecutor::executeRawPlan#nodes' => [new \ReflectionMethod(DirectNodeFrameExecutor::class, 'executeRawPlan'), 'nodes'],
    'DirectNodeFrameExecutor::executeRawPlan#outputs' => [new \ReflectionMethod(DirectNodeFrameExecutor::class, 'executeRawPlan'), 'outputs'],
    'DirectNodeFrameExecutor::readOrigin#origin' => [new \ReflectionMethod(DirectNodeFrameExecutor::class, 'readOrigin'), 'origin'],
    'SlotCompiledExecutor::readBinding#binding' => [new \ReflectionMethod(SlotCompiledExecutor::class, 'readBinding'), 'binding'],
    'dispatchBoundRoutePlan#plan' => [new \ReflectionFunction(__NAMESPACE__ . '\\dispatchBoundRoutePlan'), 'plan'],
    'ZeroNodeDispatchGate::dispatch#plan' => [new \ReflectionMethod(ZeroNodeDispatchGate::class, 'dispatch'), 'plan'],
    'projectFieldValue#field' => [new \ReflectionFunction(__NAMESPACE__ . '\\projectFieldValue'), 'field'],
    'handleOwnedDefect#diagnostic' => [new \ReflectionFunction(__NAMESPACE__ . '\\handleOwnedDefect'), 'diagnostic'],
    'StepInspectionView::__construct#occurrencePath' => [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'occurrencePath'],
    'StepInspectionView::__construct#providerContracts' => [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'providerContracts'],
    'StepInspectionView::__construct#providerLabels' => [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'providerLabels'],
    'StepInspectionView::__construct#providerLabel' => [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'providerLabel'],
    'StepInspectionView::__construct#providerContract' => [new \ReflectionMethod(StepInspectionView::class, '__construct'), 'providerContract'],
    'RouteInspectionView::__construct#targetsDigest' => [new \ReflectionMethod(RouteInspectionView::class, '__construct'), 'targetsDigest'],
    'RouteInspectionView::__construct#occurrenceCompositionMap' => [new \ReflectionMethod(RouteInspectionView::class, '__construct'), 'occurrenceCompositionMap'],
    'RouteInspectionView::__construct#steps' => [new \ReflectionMethod(RouteInspectionView::class, '__construct'), 'steps'],
    'AssemblyInspectionView::__construct#providerBindings' => [new \ReflectionMethod(AssemblyInspectionView::class, '__construct'), 'providerBindings'],
    'AssemblyInspectionView::__construct#capabilityDoubles' => [new \ReflectionMethod(AssemblyInspectionView::class, '__construct'), 'capabilityDoubles'],
    'AssemblyInspectionView::__construct#supportedRoutes' => [new \ReflectionMethod(AssemblyInspectionView::class, '__construct'), 'supportedRoutes'],
    'AssemblyInspectionView::__construct#routes' => [new \ReflectionMethod(AssemblyInspectionView::class, '__construct'), 'routes'],
    // Issue #74 M-1 / M-3 #[\SensitiveParameter] coverage
    'assertValidC3CatalogueShape#c3Catalogue' => [new \ReflectionFunction(__NAMESPACE__ . '\\assertValidC3CatalogueShape'), 'c3Catalogue'],
    'BoundRoutePlan::buildVerifiedAssemblyData#executionMode' => [new \ReflectionMethod(BoundRoutePlan::class, 'buildVerifiedAssemblyData'), 'executionMode'],
    'buildVerifiedAssemblyDataV6#source' => [new \ReflectionFunction(__NAMESPACE__ . '\\buildVerifiedAssemblyDataV6'), 'source'],
    'buildVerifiedAssemblyDataV6#bindingRows' => [new \ReflectionFunction(__NAMESPACE__ . '\\buildVerifiedAssemblyDataV6'), 'bindingRows'],
    'buildVerifiedAssemblyDataV6#allowedPolicies' => [new \ReflectionFunction(__NAMESPACE__ . '\\buildVerifiedAssemblyDataV6'), 'allowedPolicies'],
    'buildVerifiedAssemblyDataV6#executionMode' => [new \ReflectionFunction(__NAMESPACE__ . '\\buildVerifiedAssemblyDataV6'), 'executionMode'],
];
$all5bMarked = true;
foreach ($reflectionTargets5b as $reflLabel => [$reflFn, $paramName]) {
    if (!$hasSensitiveAttr($reflFn, $paramName)) {
        $all5bMarked = false;
        break;
    }
}
$check('area3_failures', '3.5-issue70-5b-reflection-all-executors-and-synthetic-marked-sensitive', $all5bMarked);

// PR #72 blind-review NB #4: malformed StepInspectionView / RouteInspectionView with canary + \stdClass
// MUST NOT leak the canary in json_encode($e->getTrace()) or $e->getTraceAsString()!
$canaryDtoSecret = 'CANARY_DTO_DETACH_SECRET_PR72_NB4';
$dtoInputsCanaryEx = $assertTraceClean(
    'pr72-nb4-stepDto-inputs-canary-redacted',
    C6FailureReason::MALFORMED_INPUT,
    static fn () => new StepInspectionView(
        0, ['s'], 'sha256', 'owned', null, null, [], [], null,
        ['bytes' => ['secret' => $canaryDtoSecret, 'bad' => new \stdClass()]],
        [],
    ),
    [$canaryDtoSecret],
);
$dtoInputsJson = json_encode($dtoInputsCanaryEx->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR);
$check('area3_failures', '3.5-pr72-nb4-stepDto-inputs-trace-json-zero-canary',
    is_string($dtoInputsJson) && !str_contains($dtoInputsJson, $canaryDtoSecret)
);
$dtoParamsCanaryEx = $assertTraceClean(
    'pr72-nb4-stepDto-parameters-canary-redacted',
    C6FailureReason::MALFORMED_INPUT,
    static fn () => new StepInspectionView(
        0, ['s'], 'sha256', 'owned', null, null, [], [], null,
        [],
        ['ver' => ['secret' => $canaryDtoSecret, 'bad' => new \stdClass()]],
    ),
    [$canaryDtoSecret],
);
$dtoParamsJson = json_encode($dtoParamsCanaryEx->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR);
$check('area3_failures', '3.5-pr72-nb4-stepDto-parameters-trace-json-zero-canary',
    is_string($dtoParamsJson) && !str_contains($dtoParamsJson, $canaryDtoSecret)
);
$dtoExportsCanaryEx = $assertTraceClean(
    'pr72-nb4-routeDto-exports-canary-redacted',
    C6FailureReason::MALFORMED_INPUT,
    static fn () => new RouteInspectionView(
        'mainnet/p2pkh', 'mainnet', 'p2pkh', 'root', 'set', 'digest', [], [],
        ['result' => ['secret' => $canaryDtoSecret, 'bad' => new \stdClass()]],
    ),
    [$canaryDtoSecret],
);
$dtoExportsJson = json_encode($dtoExportsCanaryEx->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR);
$check('area3_failures', '3.5-pr72-nb4-routeDto-exports-trace-json-zero-canary',
    is_string($dtoExportsJson) && !str_contains($dtoExportsJson, $canaryDtoSecret)
);

// PR #72 Round 2 Blocking #1 & NB #2: transitive #[\SensitiveParameter] audit — canaries in outputs/origins
// (path, from, field), wrapper params, targets, policy, and DTO sibling params must NEVER appear in
// getTraceAsString(), json_encode(getTrace()), or deep recursive (array) scans of getTrace()[*]['args'].
$assertR2TraceClean = static function (
    string $label,
    C6FailureReason $expectedReason,
    callable $fn,
    #[\SensitiveParameter] array $needles = [],
) use ($assertTraceClean, $check): C6PrimitivesException {
    $e = $assertTraceClean('r2-' . $label, $expectedReason, $fn, $needles);
    $json = json_encode($e->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR);
    $jsonClean = is_string($json);
    if ($jsonClean) {
        foreach ($needles as $needle) {
            if ($needle !== '' && str_contains($json, $needle)) {
                $jsonClean = false;
                break;
            }
        }
    }
    $check('area3_failures', "3.5-r2-json-trace-zero-canary-$label", $jsonClean && !str_contains((string) $json, 'CANARY'));
    return $e;
};

(static function (callable $assertR2TraceClean, Network $mainnet, ProviderWiring $wiringM07): void {
    $r2PathCanary = 'CANARY_R2_ORIGIN_PATH_SECRET_9f8e7d6c';
    $r2ProjRawCanary = 'CANARY_R2_PROJ_FROM_ARRAY_SECRET_1a2b3c';
    $r2FieldCanary = 'CANARY_R2_PROJ_FIELD_SECRET_4d5e6f7g';
    $r2OutCanary = 'CANARY_R2_WRAPPER_OUTPUTS_SECRET_8h9j0k';
    $r2PolicyCanary = 'CANARY_R2_WRAPPER_POLICY_SECRET_1m2n3o';
    $r2TargetCanary = 'CANARY_R2_TARGET_COMPOSITION_SECRET_4p5q';

    // OutputOrigin path & FieldProjection from/field vectors on unoptedZeroNodeControl()
    $assertR2TraceClean('b1-unopted-outputOrigin-path', C6FailureReason::MALFORMED_INPUT,
        static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh',
            ['address' => new ProbeOutputOrigin([$r2PathCanary, new \stdClass()], 'out')], '1A'),
        [$r2PathCanary]);
    $assertR2TraceClean('b1-unopted-projection-inner-from-path', C6FailureReason::MALFORMED_INPUT,
        static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh',
            ['p' => new ProbeFieldProjection(new ProbeOutputOrigin([$r2PathCanary, new \stdClass()], 'out'), 'publicKey')], '1A'),
        [$r2PathCanary]);
    $assertR2TraceClean('b1-unopted-projection-raw-array-from', C6FailureReason::MALFORMED_INPUT,
        static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh',
            ['p' => new ProbeFieldProjection(['raw' => $r2ProjRawCanary], 'publicKey')], '1A'),
        [$r2ProjRawCanary]);
    $assertR2TraceClean('b1-projection-field-string-executor-defect', C6FailureReason::INTERNAL_FAILURE,
        static fn () => DirectNodeFrameExecutor::executeRawPlan(
            [new ProbeCapabilityNode(['p'], 'sha256', ['bytes' => new ProbeFieldProjection(new ProbeRootInput('src'), $r2FieldCanary)], [])],
            [],
            true,
            ['src' => 'plain-scalar-not-projectable'],
            [],
            $wiringM07,
            [],
            $mainnet,
            'p2pkh',
        ),
        [$r2FieldCanary]);

    // buildUnoptedZeroNodePlanForControl wrapper $outputs & sibling $policy canaries
    $assertR2TraceClean('b1-wrapper-unopted-outputs-and-policy', C6FailureReason::MALFORMED_INPUT,
        static fn () => ZeroNodeDispatchGate::buildUnoptedZeroNodePlanForControl($mainnet, $r2PolicyCanary,
            ['keep' => $r2OutCanary, 'bad' => new \stdClass()], '1A'),
        [$r2OutCanary, $r2PolicyCanary]);

    // Issue #74 M-2: bare scalar outputs rejected uniformly with MALFORMED_INPUT across 1A/1B/1C with zero canary leaks,
    // while direct CompiledRoutePlan::compile() / ClosureRoutePipeline::compile() and 1B unbound ProbeOutputOrigin still
    // redact canaries on INTERNAL_FAILURE!
    $assertR2TraceClean('b1-unopted-1B-scalar-output-compile', C6FailureReason::MALFORMED_INPUT,
        static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', ['address' => $r2OutCanary], '1B'),
        [$r2OutCanary]);
    $assertR2TraceClean('b1-unopted-1C-scalar-output-compile', C6FailureReason::MALFORMED_INPUT,
        static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', ['address' => $r2OutCanary], '1C'),
        [$r2OutCanary]);
    $assertR2TraceClean('m2-direct-1B-scalar-output-compile', C6FailureReason::INTERNAL_FAILURE,
        static fn () => CompiledRoutePlan::compile([], ['address' => $r2OutCanary]),
        [$r2OutCanary]);
    $assertR2TraceClean('m2-direct-1C-scalar-output-compile', C6FailureReason::INTERNAL_FAILURE,
        static fn () => ClosureRoutePipeline::compile([], ['address' => $r2OutCanary]),
        [$r2OutCanary]);
    $r2OriginPortCanary = 'CANARY_R2_ORIGIN_PORT_SECRET_6r7s8t';
    $assertR2TraceClean('b1-unopted-1B-origin-port-compile', C6FailureReason::INTERNAL_FAILURE,
        static fn () => BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh',
            ['first' => new ProbeOutputOrigin(['s'], $r2OriginPortCanary), 'second' => new ProbeRootInput($r2OutCanary)], '1B'),
        [$r2OriginPortCanary, $r2OutCanary]);

    // $targets canaries + sibling $policy canaries through custom / zero-opt-in builders
    $r2TargetFlows = [[
        'id' => 'c1',
        'contract' => 'issue70-custom',
        'inputs' => [],
        'parameters' => [],
        'steps' => [],
        'outputs' => [],
    ]];
    $r2C2 = \M05C2Lab\contracts();
    $r2C2['issue70-custom'] = \M05C2Lab\signature([], [], []) + ['testEmptySteps' => true];
    $r2C3 = \M05C3Lab\semanticCatalogue();
    $r2C3['contracts']['issue70-custom'] = ['inputs' => [], 'parameters' => [], 'outputs' => [], 'allowZeroStepExport' => true];
    $badR2Targets = [['at' => ['pick'], 'composition' => $r2TargetCanary . ' invalid']];
    $assertR2TraceClean('b1-fromVerifiedCustomRoute-targets-policy', C6FailureReason::INVALID_DEFINITION,
        static fn () => BoundRoutePlan::fromVerifiedCustomRoute($r2TargetFlows, 'c1', $badR2Targets, $mainnet, $r2PolicyCanary, $r2C2, $r2C3, '1A'),
        [$r2TargetCanary, $r2PolicyCanary]);

    $r2Suite = ZeroNodeDispatchGate::buildFixtureSuite();
    $assertR2TraceClean('b1-fromVerifiedZeroNodeOptIn-targets-policy', C6FailureReason::INVALID_DEFINITION,
        static fn () => BoundRoutePlan::fromVerifiedZeroNodeOptIn($r2Suite['flows'], 'parent', $badR2Targets, $mainnet, $r2PolicyCanary, $r2Suite['c2Contracts'], $r2Suite['c3Catalogue'], true, '1A'),
        [$r2TargetCanary, $r2PolicyCanary]);
    $assertR2TraceClean('b1-gate-buildOptIn-targets-policy', C6FailureReason::INVALID_DEFINITION,
        static fn () => ZeroNodeDispatchGate::buildOptInZeroNodePlan($r2Suite['flows'], 'parent', $badR2Targets, $mainnet, $r2PolicyCanary, $r2Suite['c2Contracts'], $r2Suite['c3Catalogue'], true, '1A'),
        [$r2TargetCanary, $r2PolicyCanary]);
    $assertR2TraceClean('b1-enforceExpansionLimits-targets', C6FailureReason::INVALID_DEFINITION,
        static function () use ($badR2Targets): void {
            $b = 0;
            enforceExpansionLimits(['c1' => ['id' => 'c1', 'steps' => []]], 'c1', $badR2Targets, AssemblyLimits::defaultLimits(), $b);
        },
        [$r2TargetCanary]);

    // Executors & dispatchBoundRoutePlan $plan / $at / $origin / $policy frames
    $r2MissingPortCanary = 'CANARY_R2_MISSING_ROOT_INPUT_PORT_9u0v';
    $assertR2TraceClean('b1-executeRawPlan-origin-port-and-policy', C6FailureReason::INTERNAL_FAILURE,
        static fn () => DirectNodeFrameExecutor::executeRawPlan(
            [new ProbeCapabilityNode(['p'], 'sha256', ['bytes' => new ProbeRootInput($r2MissingPortCanary)], [])],
            [],
            false,
            [],
            [],
            $wiringM07,
            [],
            $mainnet,
            $r2PolicyCanary,
        ),
        [$r2MissingPortCanary, $r2PolicyCanary]);
    $r2AtCanary = 'CANARY_R2_OCCURRENCE_AT_SEGMENT_2w3x';
    $assertR2TraceClean('b1-invokeCapabilityStep-at-segment', C6FailureReason::INTERNAL_FAILURE,
        static fn () => invokeCapabilityStep(CapabilityOp::SHA256, 'sha256', [$r2AtCanary], ['bytes' => 123], [], $wiringM07, [], $mainnet, 'p2pkh', null, null),
        [$r2AtCanary]);
    foreach (['1A', '1B', '1C'] as $r2Mode) {
        $r2PlanOriginCanary = 'CANARY_R2_PLAN_EXPORT_ORIGIN_' . $r2Mode . '_4y5z';
        $assertR2TraceClean("b1-dispatch-unopted-plan-origin-$r2Mode", C6FailureReason::INTERNAL_FAILURE,
            static function () use ($r2Mode, $mainnet, $wiringM07, $r2PlanOriginCanary): void {
                $p = BoundRoutePlan::unoptedZeroNodeControl($mainnet, 'p2pkh', ['address' => new ProbeRootInput($r2PlanOriginCanary)], $r2Mode);
                dispatchBoundRoutePlan($r2Mode, $p, [], [], $wiringM07);
            },
            [$r2PlanOriginCanary]);
    }
})($assertR2TraceClean, $mainnet, $wiringM07);

// NB #2: all caller-supplied array/mixed (and string-bearing) constructor params on the 3 inspection DTOs
(static function (callable $assertR2TraceClean): void {
    $s = 'CANARY_R2_DTO_SIBLING_SECRET_6a7b8c9d';
    $dtoVectors = [
        'step-occurrencePath-guard' => static fn () => new StepInspectionView(0, [$s], '', 'owned', null, null, [], [], null, [], []),
        'step-occurrencePath-loop' => static fn () => new StepInspectionView(0, [$s, 123], 'sha256', 'owned', null, null, [], [], null, [], []),
        'step-providerContracts-guard' => static fn () => new StepInspectionView(0, ['s'], 'sha256', 'external', null, null, [$s], [], null, [], []),
        'step-providerContracts-loop' => static fn () => new StepInspectionView(0, ['s'], 'sha256', 'owned', null, null, [$s, 123], [], null, [], []),
        'step-providerLabels-guard' => static fn () => new StepInspectionView(-1, ['s'], 'sha256', 'owned', null, null, [], ['sha256' => $s], null, [], []),
        'step-providerLabels-loop' => static fn () => new StepInspectionView(0, ['s'], 'sha256', 'owned', null, null, [], ['sha256' => $s, 0 => 'x'], null, [], []),
        'step-providerLabel-string' => static fn () => new StepInspectionView(0, ['s'], 'sha256', 'owned', null, $s, [], [], null, ['x' => 'not-array'], []),
        'step-providerContract-string' => static fn () => new StepInspectionView(0, ['s'], 'sha256', 'delegated', $s, null, 'not-array', [], null, [], []),
        'step-capability-string' => static fn () => new StepInspectionView(0, ['s'], $s, 'owned', null, null, [], [], '', [], []),
        'route-targetsDigest' => static fn () => new RouteInspectionView('', 'mainnet', 'p2pkh', 'r', 'set', $s, [], [], []),
        'route-occurrenceCompositionMap-guard' => static fn () => new RouteInspectionView('rk', 'mainnet', 'p2pkh', 'r', 'set', 'd', ['k' => $s], 'not-array', []),
        'route-occurrenceCompositionMap-loop' => static fn () => new RouteInspectionView('rk', 'mainnet', 'p2pkh', 'r', 'set', 'd', ['k' => $s, 0 => 'v'], [], []),
        'route-steps' => static fn () => new RouteInspectionView('rk', 'mainnet', 'p2pkh', 'r', 'set', 'd', [], [$s], []),
        'route-policy' => static fn () => new RouteInspectionView('rk', 'mainnet', $s, 'r', '', 'd', [], [], []),
        'asm-providerBindings-guard' => static fn () => new AssemblyInspectionView(null, '', '1A', 'd', null, [], ['sha256' => $s], [], []),
        'asm-providerBindings-loop' => static fn () => new AssemblyInspectionView(null, 'b', '1A', 'd', null, [], ['sha256' => $s, 1 => 'x'], [], []),
        'asm-capabilityDoubles' => static fn () => new AssemblyInspectionView(null, 'b', '', 'd', null, [], [], ['sha256' => $s], []),
        'asm-supportedRoutes' => static fn () => new AssemblyInspectionView(null, 'b', '1A', '', null, [$s, 123], [], [], []),
        'asm-routes' => static fn () => new AssemblyInspectionView(null, 'b', '1A', 'd', null, [], [], [], ['r' => $s]),
        'asm-catalogueDigest' => static fn () => new AssemblyInspectionView(null, 'b', '1A', $s, '', [], [], [], []),
    ];
    foreach ($dtoVectors as $vLabel => $fn) {
        $assertR2TraceClean("nb2-$vLabel", C6FailureReason::MALFORMED_INPUT, $fn, [$s]);
    }
})($assertR2TraceClean);

// Issue #74 M-3: isolated zero-arg IIFE proving #1 buildVerifiedAssemblyDataV6() redacts canaries in
// $source, $bindingRows, $allowedPolicies, and $executionMode with zero leaks in trace string / JSON / args!
(static function () use ($check, $shippedDefs): void {
    $srcCanary = 'CANARY_M3_BUILD_VERIFIED_SOURCE_918273';
    $rowCanary = 'CANARY_M3_BUILD_VERIFIED_ROWS_456789';
    $polCanary = 'CANARY_M3_BUILD_VERIFIED_POLS_314159';
    $modeCanary = 'CANARY_M3_BUILD_VERIFIED_MODE_271828';
    $needles = [$srcCanary, $rowCanary, $polCanary, $modeCanary];

    $scanTree = static function (mixed $v) use (&$scanTree, $needles): bool {
        if (is_string($v)) {
            foreach ($needles as $n) {
                if (str_contains($v, $n)) {
                    return true;
                }
            }
            return str_contains($v, 'CANARY_M3_');
        }
        if (is_array($v)) {
            foreach ($v as $k => $val) {
                if ((is_string($k) && $scanTree($k)) || $scanTree($val)) {
                    return true;
                }
            }
            return false;
        }
        if (is_object($v) && !($v instanceof \SensitiveParameterValue)) {
            return $scanTree((array) $v);
        }
        return false;
    };

    $vectors = [
        'bad-source-and-rows' => [
            C6FailureReason::INVALID_DEFINITION,
            static fn () => buildVerifiedAssemblyDataV6(
                [['id' => $srcCanary, 'contract' => 'public-address', 'steps' => 'bad', 'outputs' => []]],
                $shippedDefs,
                [['network' => 'mainnet', 'policy' => $rowCanary, 'set' => 's', 'root' => 'r', 'targets' => []]],
                [$polCanary => true],
                'public-address',
                true,
                true,
                '1A',
                'rev-m3',
                null,
            ),
        ],
        'bad-execution-mode' => [
            C6FailureReason::INVALID_DEFINITION,
            static fn () => buildVerifiedAssemblyDataV6(
                [['id' => $srcCanary]],
                $shippedDefs,
                [['network' => 'mainnet', 'policy' => $rowCanary]],
                [$polCanary => true],
                'public-address',
                true,
                true,
                $modeCanary,
                'rev-m3',
                null,
            ),
        ],
    ];

    foreach ($vectors as $vLabel => [$expectedReason, $fn]) {
        $caught = null;
        try {
            $fn();
        } catch (C6PrimitivesException $e) {
            $caught = $e;
        }
        $hasV6Frame = false;
        if ($caught !== null) {
            foreach ($caught->getTrace() as $frame) {
                if (isset($frame['function']) && str_ends_with((string) $frame['function'], 'buildVerifiedAssemblyDataV6')) {
                    $hasV6Frame = true;
                    break;
                }
            }
        }
        $traceStr = $caught?->getTraceAsString() ?? '';
        $traceJson = $caught !== null ? (json_encode($caught->getTrace(), JSON_PARTIAL_OUTPUT_ON_ERROR) ?: '') : '';
        $argsLeaked = $caught !== null && $scanTree($caught->getTrace());
        $strClean = $caught !== null && !$scanTree($traceStr) && !$scanTree($traceJson) && !$argsLeaked;
        $check('area3_failures', "3.5-issue74-m3-buildVerifiedAssemblyDataV6-zero-canary-$vLabel",
            $caught instanceof C6PrimitivesException
            && $caught->reason === $expectedReason
            && $hasV6Frame
            && $strClean
        );
    }
})();
unset($assertR2TraceClean);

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
