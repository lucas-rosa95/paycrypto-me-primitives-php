<?php
declare(strict_types=0);

namespace M05C6Lab;

use M05C3Lab\ImmutableNetworkDefinition as Network;
use M05C5Lab\AdmittedPlanRecord;
use M05C5Lab\AuditExecutionLog;
use M05C5Lab\AuditSourceCapture;
use M05C5Lab\CapabilityDouble;
use M05C5Lab\NetworkPairedSelection;
use M05C5Lab\PlanProvenance;
use M05C5Lab\ProviderWiring;
use M05C5Lab\QualificationCatalogue;

// Explicit weak-caller (declare(strict_types=0)) F3 replay helper — ZERO eval()!
// Returns invoker closures compiled in PHP weak-typing mode so every C6 externally callable surface
// is tested against genuine weak-mode caller coercion semantics.

$weakIntCallee = static fn (#[\SensitiveParameter] int $n): int => $n;
$weakStrCallee = static fn (#[\SensitiveParameter] string $s): string => $s;
$weakBoolCallee = static fn (#[\SensitiveParameter] bool $b): bool => $b;

return [
    // Weak-coercion canary proofs confirming declare(strict_types=0) is genuinely active in this file.
    'proveWeakInt' => static fn (mixed $v): int => $weakIntCallee($v),
    'proveWeakStr' => static fn (mixed $v): string => $weakStrCallee($v),
    'proveWeakBool' => static fn (mixed $v): bool => $weakBoolCallee($v),

    // Surface 1: ShippedAssemblyV6::derivePublic() & QualificationAssemblyV6::derivePublic() (all 4 args + secondary $log)
    'shippedDerivePublic' => static fn (
        ShippedAssemblyV6 $asm,
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        #[\SensitiveParameter] mixed $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $log = null,
    ): C6PublicAddressResult => $asm->derivePublic($extendedPublicKey, $relativePath, $network, $policy, $log),

    'qualDerivePublic' => static fn (
        QualificationAssemblyV6 $asm,
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
        #[\SensitiveParameter] mixed $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $log = null,
    ): C6PublicAddressResult => $asm->derivePublic($extendedPublicKey, $relativePath, $network, $policy, $log),

    // Surface 2: Inspection & route-key lookups (inspectRoute, inspectRouteAsArray, provenanceForRoute, admittedPlanRecord, select, selectionForRoute)
    'shippedInspectRoute' => static fn (ShippedAssemblyV6 $asm, #[\SensitiveParameter] mixed $routeKey): RouteInspectionView =>
        $asm->inspectRoute($routeKey),
    'shippedInspectRouteAsArray' => static fn (ShippedAssemblyV6 $asm, #[\SensitiveParameter] mixed $routeKey): array =>
        $asm->inspectRouteAsArray($routeKey),
    'shippedProvenanceForRoute' => static fn (ShippedAssemblyV6 $asm, #[\SensitiveParameter] mixed $routeKey): PlanProvenance =>
        $asm->provenanceForRoute($routeKey),
    'shippedAdmittedPlanRecord' => static fn (ShippedAssemblyV6 $asm, #[\SensitiveParameter] mixed $routeKey): AdmittedPlanRecord =>
        $asm->admittedPlanRecord($routeKey),
    'shippedSelect' => static fn (ShippedAssemblyV6 $asm, #[\SensitiveParameter] mixed $network, #[\SensitiveParameter] mixed $policy): NetworkPairedSelection =>
        $asm->select($network, $policy),
    'shippedSelectionForRoute' => static fn (ShippedAssemblyV6 $asm, #[\SensitiveParameter] mixed $routeKey): NetworkPairedSelection =>
        $asm->selectionForRoute($routeKey),

    'qualInspectRoute' => static fn (QualificationAssemblyV6 $asm, #[\SensitiveParameter] mixed $routeKey): RouteInspectionView =>
        $asm->inspectRoute($routeKey),
    'qualInspectRouteAsArray' => static fn (QualificationAssemblyV6 $asm, #[\SensitiveParameter] mixed $routeKey): array =>
        $asm->inspectRouteAsArray($routeKey),
    'qualProvenanceForRoute' => static fn (QualificationAssemblyV6 $asm, #[\SensitiveParameter] mixed $routeKey): PlanProvenance =>
        $asm->provenanceForRoute($routeKey),
    'qualAdmittedPlanRecord' => static fn (QualificationAssemblyV6 $asm, #[\SensitiveParameter] mixed $routeKey): AdmittedPlanRecord =>
        $asm->admittedPlanRecord($routeKey),

    // Surface 3: Assembly factories ($executionMode — agreed default '1A')
    'buildShipped' => static fn (
        ProviderWiring $wiring,
        #[\SensitiveParameter] mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): ShippedAssemblyV6 => ShippedAssemblyV6::buildShipped($wiring, $executionMode, $limits),

    'buildM06P2pkh' => static fn (
        ProviderWiring $wiring,
        #[\SensitiveParameter] mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): ShippedAssemblyV6 => ShippedAssemblyV6::buildM06P2pkh($wiring, $executionMode, $limits),

    /** @param list<CapabilityDouble> $doubles */
    'buildQualification' => static fn (
        QualificationCatalogue $catalogue,
        ProviderWiring $wiring,
        #[\SensitiveParameter] array $doubles = [],
        #[\SensitiveParameter] mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
        ?AuditSourceCapture $capture = null,
    ): QualificationAssemblyV6 => QualificationAssemblyV6::build(
        $catalogue,
        $wiring,
        $doubles,
        $executionMode,
        $limits,
        $capture,
    ),

    // Surface 4: C6PointAdditionOutcome::finite()
    'pointOutcomeFinite' => static fn (#[\SensitiveParameter] mixed $compressedPublicKey): C6PointAdditionOutcome =>
        C6PointAdditionOutcome::finite($compressedPublicKey),

    // Surface 5: AssemblyLimits::fromValues() (all 5 limit arguments)
    'assemblyLimitsFromValues' => static fn (
        #[\SensitiveParameter] mixed $maxFlows,
        #[\SensitiveParameter] mixed $maxStepsPerFlow,
        #[\SensitiveParameter] mixed $maxExpandedNodesPerRoute,
        #[\SensitiveParameter] mixed $maxTotalExpandedNodes,
        #[\SensitiveParameter] mixed $maxOccurrenceDepth,
    ): AssemblyLimits => AssemblyLimits::fromValues(
        $maxFlows,
        $maxStepsPerFlow,
        $maxExpandedNodesPerRoute,
        $maxTotalExpandedNodes,
        $maxOccurrenceDepth,
    ),

    // Surface 6 (NB2): Hardened secondary/helper C6 surfaces
    'qualExecuteSyntheticRoute' => static fn (
        QualificationAssemblyV6 $asm,
        #[\SensitiveParameter] mixed $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $address,
        #[\SensitiveParameter] mixed $log = null,
    ): array => $asm->executeSyntheticRoute($network, $policy, $address, $log),

    'zeroNodeDispatch' => static fn (
        #[\SensitiveParameter] mixed $executionMode,
        #[\SensitiveParameter] BoundRoutePlan $plan,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        ProviderWiring $wiring,
        ?AuditExecutionLog $log = null,
    ): array => ZeroNodeDispatchGate::dispatch($executionMode, $plan, $rootInputs, $rootParams, $wiring, $log),

    'buildShippedWithIndexingMode' => static fn (
        ProviderWiring $wiring,
        #[\SensitiveParameter] mixed $executionMode = '1A',
        #[\SensitiveParameter] mixed $indexOnce = true,
        ?AssemblyLimits $limits = null,
    ): ShippedAssemblyV6 => ShippedAssemblyV6::buildShippedWithIndexingMode($wiring, $executionMode, $indexOnce, $limits),

    'buildUnoptedZeroNodePlanForControl' => static fn (
        Network $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $outputs,
        #[\SensitiveParameter] mixed $executionMode = '1A',
    ): BoundRoutePlan => ZeroNodeDispatchGate::buildUnoptedZeroNodePlanForControl($network, $policy, $outputs, $executionMode),

    'buildOptInZeroNodePlan' => static fn (
        #[\SensitiveParameter] array $normalizedFlows,
        #[\SensitiveParameter] mixed $root,
        #[\SensitiveParameter] array $targets,
        Network $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] array $c2Contracts,
        #[\SensitiveParameter] array $c3Catalogue,
        #[\SensitiveParameter] mixed $explicitContractOptIn,
        #[\SensitiveParameter] mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): BoundRoutePlan => ZeroNodeDispatchGate::buildOptInZeroNodePlan(
        $normalizedFlows,
        $root,
        $targets,
        $network,
        $policy,
        $c2Contracts,
        $c3Catalogue,
        $explicitContractOptIn,
        $executionMode,
        $limits,
    ),

    'expandFlowWithLimits' => static function (
        #[\SensitiveParameter] array $source,
        #[\SensitiveParameter] string $root,
        #[\SensitiveParameter] array $targets,
        #[\SensitiveParameter] string $network,
        AssemblyLimits $limits,
        #[\SensitiveParameter] int &$totalNodesBudgetUsed,
        #[\SensitiveParameter] ?array $c2Contracts = null,
        #[\SensitiveParameter] string $declaration = 'bounded',
    ): array {
        return expandFlowWithLimits(
            $source,
            $root,
            $targets,
            $network,
            $limits,
            $totalNodesBudgetUsed,
            $c2Contracts,
            $declaration,
        );
    },

    'boundRoutePlanFromCustomRoute' => static fn (
        #[\SensitiveParameter] array $normalizedFlows,
        #[\SensitiveParameter] mixed $root,
        #[\SensitiveParameter] array $targets,
        Network $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] array $c2Contracts,
        #[\SensitiveParameter] array $c3Catalogue,
        #[\SensitiveParameter] mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): BoundRoutePlan => BoundRoutePlan::fromVerifiedCustomRoute(
        $normalizedFlows,
        $root,
        $targets,
        $network,
        $policy,
        $c2Contracts,
        $c3Catalogue,
        $executionMode,
        $limits,
    ),

    'executeRawPlan' => static fn (
        #[\SensitiveParameter] array $nodes,
        #[\SensitiveParameter] array $outputs,
        #[\SensitiveParameter] mixed $zeroNodeOptIn,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] ProviderWiring $wiring,
        #[\SensitiveParameter] array $capabilityDoubles,
        Network $boundNetwork,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] ?array $expectedPath = null,
        ?AuditExecutionLog $log = null,
        C6DefectPolicy $defectPolicy = C6DefectPolicy::NORMALIZE_INTERNAL_FAILURE,
    ): array => DirectNodeFrameExecutor::executeRawPlan(
        $nodes,
        $outputs,
        $zeroNodeOptIn,
        $rootInputs,
        $rootParams,
        $wiring,
        $capabilityDoubles,
        $boundNetwork,
        $policy,
        $expectedPath,
        $log,
        $defectPolicy,
    ),

    'executeTuplePlan' => static fn (
        #[\SensitiveParameter] array $tuplePlan,
        #[\SensitiveParameter] mixed $zeroNodeOptIn,
        #[\SensitiveParameter] array $rootInputs,
        #[\SensitiveParameter] array $rootParams,
        #[\SensitiveParameter] ProviderWiring $wiring,
        Network $boundNetwork,
        #[\SensitiveParameter] mixed $policy,
    ): array => CompactSlotLoweringControl::executeTuplePlan(
        $tuplePlan,
        $zeroNodeOptIn,
        $rootInputs,
        $rootParams,
        $wiring,
        $boundNetwork,
        $policy,
    ),

    'newPublicAddressResult' => static fn (
        #[\SensitiveParameter] mixed $address,
        #[\SensitiveParameter] mixed $network,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $relativePath,
    ): C6PublicAddressResult => new C6PublicAddressResult($address, $network, $policy, $relativePath),

    'newAdmittedPublicRequest' => static fn (
        #[\SensitiveParameter] mixed $networkId,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $extendedPublicKey,
        #[\SensitiveParameter] mixed $relativePath,
    ): C6AdmittedPublicRequest => new C6AdmittedPublicRequest($networkId, $policy, $extendedPublicKey, $relativePath),

    'newExtendedPublicNode' => static fn (
        #[\SensitiveParameter] mixed $version,
        #[\SensitiveParameter] mixed $depth,
        #[\SensitiveParameter] mixed $parentFingerprint,
        #[\SensitiveParameter] mixed $childNumber,
        #[\SensitiveParameter] mixed $chainCode,
        #[\SensitiveParameter] mixed $publicKey,
    ): C6ExtendedPublicNode => new C6ExtendedPublicNode(
        $version,
        $depth,
        $parentFingerprint,
        $childNumber,
        $chainCode,
        $publicKey,
    ),

    'newStepInspectionView' => static fn (
        #[\SensitiveParameter] mixed $index,
        #[\SensitiveParameter] mixed $occurrencePath,
        #[\SensitiveParameter] mixed $capability,
        #[\SensitiveParameter] mixed $ownership,
        #[\SensitiveParameter] mixed $providerContract,
        #[\SensitiveParameter] mixed $providerLabel,
        #[\SensitiveParameter] mixed $providerContracts,
        #[\SensitiveParameter] mixed $providerLabels,
        #[\SensitiveParameter] mixed $tier2DoubleLabel,
        #[\SensitiveParameter] mixed $inputs,
        #[\SensitiveParameter] mixed $parameters,
    ): StepInspectionView => new StepInspectionView(
        $index,
        $occurrencePath,
        $capability,
        $ownership,
        $providerContract,
        $providerLabel,
        $providerContracts,
        $providerLabels,
        $tier2DoubleLabel,
        $inputs,
        $parameters,
    ),

    'newRouteInspectionView' => static fn (
        #[\SensitiveParameter] mixed $routeKey,
        #[\SensitiveParameter] mixed $networkId,
        #[\SensitiveParameter] mixed $policy,
        #[\SensitiveParameter] mixed $root,
        #[\SensitiveParameter] mixed $bindingSetId,
        #[\SensitiveParameter] mixed $targetsDigest,
        #[\SensitiveParameter] mixed $occurrenceCompositionMap,
        #[\SensitiveParameter] mixed $steps,
        #[\SensitiveParameter] mixed $exports,
    ): RouteInspectionView => new RouteInspectionView(
        $routeKey,
        $networkId,
        $policy,
        $root,
        $bindingSetId,
        $targetsDigest,
        $occurrenceCompositionMap,
        $steps,
        $exports,
    ),

    'newAssemblyInspectionView' => static fn (
        #[\SensitiveParameter] mixed $revisionId,
        #[\SensitiveParameter] mixed $boundaryKind,
        #[\SensitiveParameter] mixed $executionMode,
        #[\SensitiveParameter] mixed $catalogueDigest,
        #[\SensitiveParameter] mixed $preludeCapability,
        #[\SensitiveParameter] mixed $supportedRoutes,
        #[\SensitiveParameter] mixed $providerBindings,
        #[\SensitiveParameter] mixed $capabilityDoubles,
        #[\SensitiveParameter] mixed $routes,
    ): AssemblyInspectionView => new AssemblyInspectionView(
        $revisionId,
        $boundaryKind,
        $executionMode,
        $catalogueDigest,
        $preludeCapability,
        $supportedRoutes,
        $providerBindings,
        $capabilityDoubles,
        $routes,
    ),
];
