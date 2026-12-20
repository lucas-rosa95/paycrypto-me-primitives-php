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

$weakIntCallee = static fn (int $n): int => $n;
$weakStrCallee = static fn (string $s): string => $s;
$weakBoolCallee = static fn (bool $b): bool => $b;

return [
    // Weak-coercion canary proofs confirming declare(strict_types=0) is genuinely active in this file.
    'proveWeakInt' => static fn (mixed $v): int => $weakIntCallee($v),
    'proveWeakStr' => static fn (mixed $v): string => $weakStrCallee($v),
    'proveWeakBool' => static fn (mixed $v): bool => $weakBoolCallee($v),

    // Surface 1: ShippedAssemblyV6::derivePublic() & QualificationAssemblyV6::derivePublic() (all 4 args + secondary $log)
    'shippedDerivePublic' => static fn (
        ShippedAssemblyV6 $asm,
        mixed $extendedPublicKey,
        mixed $relativePath,
        mixed $network,
        mixed $policy,
        mixed $log = null,
    ): C6PublicAddressResult => $asm->derivePublic($extendedPublicKey, $relativePath, $network, $policy, $log),

    'qualDerivePublic' => static fn (
        QualificationAssemblyV6 $asm,
        mixed $extendedPublicKey,
        mixed $relativePath,
        mixed $network,
        mixed $policy,
        mixed $log = null,
    ): C6PublicAddressResult => $asm->derivePublic($extendedPublicKey, $relativePath, $network, $policy, $log),

    // Surface 2: Inspection & route-key lookups (inspectRoute, inspectRouteAsArray, provenanceForRoute, admittedPlanRecord, select, selectionForRoute)
    'shippedInspectRoute' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): RouteInspectionView =>
        $asm->inspectRoute($routeKey),
    'shippedInspectRouteAsArray' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): array =>
        $asm->inspectRouteAsArray($routeKey),
    'shippedProvenanceForRoute' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): PlanProvenance =>
        $asm->provenanceForRoute($routeKey),
    'shippedAdmittedPlanRecord' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): AdmittedPlanRecord =>
        $asm->admittedPlanRecord($routeKey),
    'shippedSelect' => static fn (ShippedAssemblyV6 $asm, mixed $network, mixed $policy): NetworkPairedSelection =>
        $asm->select($network, $policy),
    'shippedSelectionForRoute' => static fn (ShippedAssemblyV6 $asm, mixed $routeKey): NetworkPairedSelection =>
        $asm->selectionForRoute($routeKey),

    'qualInspectRoute' => static fn (QualificationAssemblyV6 $asm, mixed $routeKey): RouteInspectionView =>
        $asm->inspectRoute($routeKey),
    'qualInspectRouteAsArray' => static fn (QualificationAssemblyV6 $asm, mixed $routeKey): array =>
        $asm->inspectRouteAsArray($routeKey),
    'qualProvenanceForRoute' => static fn (QualificationAssemblyV6 $asm, mixed $routeKey): PlanProvenance =>
        $asm->provenanceForRoute($routeKey),
    'qualAdmittedPlanRecord' => static fn (QualificationAssemblyV6 $asm, mixed $routeKey): AdmittedPlanRecord =>
        $asm->admittedPlanRecord($routeKey),

    // Surface 3: Assembly factories ($executionMode — agreed default '1A')
    'buildShipped' => static fn (
        ProviderWiring $wiring,
        mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): ShippedAssemblyV6 => ShippedAssemblyV6::buildShipped($wiring, $executionMode, $limits),

    'buildM06P2pkh' => static fn (
        ProviderWiring $wiring,
        mixed $executionMode = '1A',
        ?AssemblyLimits $limits = null,
    ): ShippedAssemblyV6 => ShippedAssemblyV6::buildM06P2pkh($wiring, $executionMode, $limits),

    /** @param list<CapabilityDouble> $doubles */
    'buildQualification' => static fn (
        QualificationCatalogue $catalogue,
        ProviderWiring $wiring,
        array $doubles = [],
        mixed $executionMode = '1A',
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
    'pointOutcomeFinite' => static fn (mixed $compressedPublicKey): C6PointAdditionOutcome =>
        C6PointAdditionOutcome::finite($compressedPublicKey),

    // Surface 5: AssemblyLimits::fromValues() (all 5 limit arguments)
    'assemblyLimitsFromValues' => static fn (
        mixed $maxFlows,
        mixed $maxStepsPerFlow,
        mixed $maxExpandedNodesPerRoute,
        mixed $maxTotalExpandedNodes,
        mixed $maxOccurrenceDepth,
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
        mixed $network,
        mixed $policy,
        mixed $address,
        mixed $log = null,
    ): array => $asm->executeSyntheticRoute($network, $policy, $address, $log),

    'zeroNodeDispatch' => static fn (
        mixed $executionMode,
        BoundRoutePlan $plan,
        array $rootInputs,
        array $rootParams,
        ProviderWiring $wiring,
        ?AuditExecutionLog $log = null,
    ): array => ZeroNodeDispatchGate::dispatch($executionMode, $plan, $rootInputs, $rootParams, $wiring, $log),

    'buildShippedWithIndexingMode' => static fn (
        ProviderWiring $wiring,
        mixed $executionMode = '1A',
        mixed $indexOnce = true,
        ?AssemblyLimits $limits = null,
    ): ShippedAssemblyV6 => ShippedAssemblyV6::buildShippedWithIndexingMode($wiring, $executionMode, $indexOnce, $limits),

    'buildUnoptedZeroNodePlanForControl' => static fn (
        Network $network,
        mixed $policy,
        mixed $outputs,
        mixed $executionMode = '1A',
    ): BoundRoutePlan => ZeroNodeDispatchGate::buildUnoptedZeroNodePlanForControl($network, $policy, $outputs, $executionMode),

    'buildOptInZeroNodePlan' => static fn (
        array $normalizedFlows,
        mixed $root,
        array $targets,
        Network $network,
        mixed $policy,
        array $c2Contracts,
        array $c3Catalogue,
        mixed $explicitContractOptIn,
        mixed $executionMode = '1A',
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

    'boundRoutePlanFromCustomRoute' => static fn (
        array $normalizedFlows,
        mixed $root,
        array $targets,
        Network $network,
        mixed $policy,
        array $c2Contracts,
        array $c3Catalogue,
        mixed $executionMode = '1A',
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
        array $nodes,
        array $outputs,
        mixed $zeroNodeOptIn,
        array $rootInputs,
        array $rootParams,
        ProviderWiring $wiring,
        array $capabilityDoubles,
        Network $boundNetwork,
        mixed $policy,
        ?array $expectedPath = null,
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
        array $tuplePlan,
        mixed $zeroNodeOptIn,
        array $rootInputs,
        array $rootParams,
        ProviderWiring $wiring,
        Network $boundNetwork,
        mixed $policy,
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
        mixed $address,
        mixed $network,
        mixed $policy,
        mixed $relativePath,
    ): C6PublicAddressResult => new C6PublicAddressResult($address, $network, $policy, $relativePath),

    'newAdmittedPublicRequest' => static fn (
        mixed $networkId,
        mixed $policy,
        mixed $extendedPublicKey,
        mixed $relativePath,
    ): C6AdmittedPublicRequest => new C6AdmittedPublicRequest($networkId, $policy, $extendedPublicKey, $relativePath),

    'newExtendedPublicNode' => static fn (
        mixed $version,
        mixed $depth,
        mixed $parentFingerprint,
        mixed $childNumber,
        mixed $chainCode,
        mixed $publicKey,
    ): C6ExtendedPublicNode => new C6ExtendedPublicNode(
        $version,
        $depth,
        $parentFingerprint,
        $childNumber,
        $chainCode,
        $publicKey,
    ),

    'newStepInspectionView' => static fn (
        mixed $index,
        mixed $occurrencePath,
        mixed $capability,
        mixed $ownership,
        mixed $providerContract,
        mixed $providerLabel,
        mixed $providerContracts,
        mixed $providerLabels,
        mixed $tier2DoubleLabel,
        mixed $inputs,
        mixed $parameters,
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
        mixed $routeKey,
        mixed $networkId,
        mixed $policy,
        mixed $root,
        mixed $bindingSetId,
        mixed $targetsDigest,
        mixed $occurrenceCompositionMap,
        mixed $steps,
        mixed $exports,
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
        mixed $revisionId,
        mixed $boundaryKind,
        mixed $executionMode,
        mixed $catalogueDigest,
        mixed $preludeCapability,
        mixed $supportedRoutes,
        mixed $providerBindings,
        mixed $capabilityDoubles,
        mixed $routes,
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
