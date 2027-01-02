<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class BoundRoute
{
    /**
     * @param list<array{0: string, 1: string, 2: list<string>, 3: list<string>}> $nodes
     * @param array<string, string> $outputs
     * @param \Closure|(array{0: class-string, 1: string}&callable)|null $entryAdapter
     * @param \Closure|(array{0: class-string, 1: string}&callable)|null $resultAdapter
     */
    private function __construct(
        public string $routeKey,
        public ProtocolNetworkDefinition $network,
        public string $policy,
        public string $bodyContract,
        public string $rootFlow,
        public array $nodes,
        public array $outputs,
        public \Closure|array|null $entryAdapter,
        public \Closure|array|null $resultAdapter,
    ) {}

    /**
     * Sealed verified builder: enforces limits, expands route, verifies reached subcompositions,
     * verifies multi-input DAG lineage + SecurityTier, validates required provider contracts, and
     * shares verified immutable node/export templates across networks sharing (rootFlow, contract, policy, targets).
     *
     * @param array<string, true> $verifiedSubCache
     * @param array<string, array{nodes: list<array{0: string, 1: string, 2: list<string>, 3: list<string>}>, outputs: array<string, string>, maxDepth?: int, maxSteps?: int}> $verifiedTemplateCache
     */
    public static function fromVerifiedCatalogue(
        VerifiedFlowCatalogue $catalogue,
        RouteSpec $spec,
        #[\SensitiveParameter]
        GenericProviderWiring $wiring,
        AssemblyLimits $limits,
        int &$totalNodesBudget = 0,
        array &$verifiedSubCache = [],
        array &$verifiedTemplateCache = [],
    ): self {
        if ($totalNodesBudget < 0) {
            throw new CoreException(CoreFailureReason::MALFORMED_INPUT, 'negative-total-budget');
        }
        if ($totalNodesBudget > $limits->maxTotalExpandedNodes) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }
        $workingBudget = $totalNodesBudget;
        $pack = $catalogue->pack;
        $net = $catalogue->networksById[$spec->networkId]
            ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-route-network');
        if (!isset($pack->networkSchema->allowedPolicies[$spec->policy])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-route-policy');
        }
        if (!isset($catalogue->indexedFlows[$spec->rootFlow])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-root-flow');
        }
        $rootContractId = $catalogue->indexedFlows[$spec->rootFlow]->contract;
        if ($rootContractId !== $spec->expectedBodyContract) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'wrong-body-contract');
        }

        $bindings = RouteExpander::normalizeTargets($spec->targets);
        ksort($bindings, SORT_STRING);
        $templateKey = $spec->rootFlow . "\0" . $rootContractId . "\0" . $spec->policy . "\0" . RouteExpander::encodeTargetsKey($bindings);

        $maxDepthReached = 0;
        $maxStepsReached = 0;
        if (isset($verifiedTemplateCache[$templateKey])) {
            $fromCache = true;
            $cached = $verifiedTemplateCache[$templateKey];
            $cachedCount = count($cached['nodes']);
            $cachedMaxDepth = $cached['maxDepth'] ?? 1;
            $cachedMaxSteps = $cached['maxSteps'] ?? 0;
            if (
                $cachedCount > $limits->maxExpandedNodesPerRoute
                || $cachedMaxDepth > $limits->maxOccurrenceDepth
                || $cachedMaxSteps > $limits->maxStepsPerFlow
                || $cachedCount > $limits->maxTotalExpandedNodes - $workingBudget
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
            }
            $expandedNodes = $cached['nodes'];
            $exports = $cached['outputs'];
            $workingBudget += $cachedCount;
        } else {
            $fromCache = false;
            $routeNodeBudget = 0;
            $limitStack = [];
            RouteExpander::enforceLimitsWalk(
                $catalogue->indexedFlows,
                $spec->rootFlow,
                [],
                0,
                $bindings,
                $limits,
                $routeNodeBudget,
                $workingBudget,
                $limitStack,
                $maxDepthReached,
                $maxStepsReached,
            );
            unset($limitStack);

            $expandedNodes = [];
            $usedBindings = [];
            /** @var array<string, array{0: string, 1: array<string, string>}> $reachedSubs */
            $reachedSubs = [];
            $rootContract = $pack->contracts[$rootContractId];
            [$rootInOrigins, $rootParamOrigins] = RouteExpander::rootOrigins($rootContract);

            $exports = RouteExpander::expandFlow(
                $spec->rootFlow,
                $catalogue->indexedFlows,
                $pack->contracts,
                $pack->capabilities,
                $bindings,
                $usedBindings,
                $expandedNodes,
                $reachedSubs,
                [],
                $rootInOrigins,
                $rootParamOrigins,
                [],
            );
            if (count($usedBindings) !== count($bindings)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unused-occurrence-binding');
            }
            if ($expandedNodes === []) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'zero-step-not-permitted');
            }

            // Verify every reached subcomposition ONCE per (subId, policy, slicedBindings) (cached across routes).
            foreach ($reachedSubs as [$subId, $slicedBindings]) {
                $subCacheKey = $subId . "\0" . $spec->policy . "\0" . RouteExpander::encodeTargetsKey($slicedBindings);
                if (isset($verifiedSubCache[$subCacheKey])) {
                    continue;
                }
                $subContractId = $catalogue->indexedFlows[$subId]->contract;
                if (!isset($pack->contracts[$subContractId])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
                }
                $subContract = $pack->contracts[$subContractId];
                [$subInOrigins, $subParamOrigins] = RouteExpander::rootOrigins($subContract);
                $subNodes = [];
                $subUsed = [];
                $subNested = [];
                $subExports = RouteExpander::expandFlow(
                    $subId,
                    $catalogue->indexedFlows,
                    $pack->contracts,
                    $pack->capabilities,
                    $slicedBindings,
                    $subUsed,
                    $subNodes,
                    $subNested,
                    [],
                    $subInOrigins,
                    $subParamOrigins,
                    [],
                );
                LineageVerifier::verifyRouteLineage(
                    $subNodes,
                    $subExports,
                    $subContract,
                    $pack->capabilities,
                    $catalogue->projections,
                    $spec->policy,
                    $pack->maxSecurityTier,
                );
                $verifiedSubCache[$subCacheKey] = true;
                unset($subNodes, $subExports, $subUsed, $subNested);
            }

            // Verify complete expanded route DAG lineage + SecurityTier.
            LineageVerifier::verifyRouteLineage(
                $expandedNodes,
                $exports,
                $rootContract,
                $pack->capabilities,
                $catalogue->projections,
                $spec->policy,
                $pack->maxSecurityTier,
            );
        }

        // Verify every capability's required provider contracts are bound (runs on template cache hits too).
        foreach ($expandedNodes as $node) {
            $desc = $pack->capabilities[$node[1]]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-capability');
            foreach ($desc->providerContracts as $reqContract) {
                $wiring->get($reqContract);
            }
        }

        if (!$fromCache) {
            $verifiedTemplateCache[$templateKey] = [
                'nodes' => $expandedNodes,
                'outputs' => $exports,
                'maxDepth' => $maxDepthReached,
                'maxSteps' => $maxStepsReached,
            ];
        }
        $totalNodesBudget = $workingBudget;

        return new self(
            $spec->routeKey(),
            $net,
            $spec->policy,
            $rootContractId,
            $spec->rootFlow,
            $expandedNodes,
            $exports,
            $spec->entryAdapter,
            $spec->resultAdapter,
        );
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}
