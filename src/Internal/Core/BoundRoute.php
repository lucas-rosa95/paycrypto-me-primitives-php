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
        $rootContractId = $catalogue->indexedFlows[$spec->rootFlow]['contract'];
        if (!is_string($rootContractId) || $rootContractId !== $spec->expectedBodyContract) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'wrong-body-contract');
        }

        $bindings = self::normalizeTargets($spec->targets);
        ksort($bindings, SORT_STRING);
        $templateKey = $spec->rootFlow . "\0" . $rootContractId . "\0" . $spec->policy . "\0" . self::encodeTargetsKey($bindings);

        $maxDepthReached = 0;
        $maxStepsReached = 0;
        if (isset($verifiedTemplateCache[$templateKey])) {
            $fromCache = true;
            $cached = $verifiedTemplateCache[$templateKey];
            $cachedCount = count($cached['nodes']);
            $cachedMaxDepth = $cached['maxDepth'] ?? 1;
            $cachedMaxSteps = $cached['maxSteps'] ?? 0;
            if ($cachedCount > $limits->maxExpandedNodesPerRoute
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
            self::enforceLimitsWalk(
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

            $rootInOrigins = [];
            foreach ($rootContract->inputs as $p => $_t) {
                $rootInOrigins[$p] = 'i' . $p;
            }
            $rootParamOrigins = [];
            foreach ($rootContract->parameters as $p => $_t) {
                $rootParamOrigins[$p] = 'p' . $p;
            }

            $exports = self::expandFlow(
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
                $subCacheKey = $subId . "\0" . $spec->policy . "\0" . self::encodeTargetsKey($slicedBindings);
                if (isset($verifiedSubCache[$subCacheKey])) {
                    continue;
                }
                $subFlow = $catalogue->indexedFlows[$subId];
                $subContractId = $subFlow['contract'];
                if (!is_string($subContractId) || !isset($pack->contracts[$subContractId])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
                }
                $subContract = $pack->contracts[$subContractId];
                $subInOrigins = [];
                foreach ($subContract->inputs as $p => $_t) {
                    $subInOrigins[$p] = 'i' . $p;
                }
                $subParamOrigins = [];
                foreach ($subContract->parameters as $p => $_t) {
                    $subParamOrigins[$p] = 'p' . $p;
                }
                $subNodes = [];
                $subUsed = [];
                $subNested = [];
                $subExports = self::expandFlow(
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
                self::verifyRouteLineage(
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
            self::verifyRouteLineage(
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

    /** @param array<string, string> $sortedBindings */
    private static function encodeTargetsKey(array $sortedBindings): string
    {
        if ($sortedBindings === []) {
            return '';
        }
        $parts = [];
        foreach ($sortedBindings as $pathKey => $comp) {
            $parts[] = $pathKey . '=' . $comp;
        }

        return implode("\x1f", $parts);
    }

    /**
     * @return array<string, string>
     */
    private static function normalizeTargets(mixed $targets): array
    {
        if (!is_array($targets) || !array_is_list($targets)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-targets');
        }
        $map = [];
        foreach ($targets as $entry) {
            if (!is_array($entry)
                || count($entry) !== 2
                || !array_key_exists('at', $entry)
                || !array_key_exists('composition', $entry)
                || !is_array($entry['at'])
                || $entry['at'] === []
                || !array_is_list($entry['at'])
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-target-entry');
            }
            $parts = [];
            foreach ($entry['at'] as $seg) {
                $parts[] = CoreIdentifiers::validateIdentifier($seg, 'invalid-occurrence-segment');
            }
            $key = implode("\0", $parts);
            if (isset($map[$key])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-occurrence-binding');
            }
            $map[$key] = CoreIdentifiers::validateIdentifier($entry['composition'], 'invalid-composition-id');
        }

        return $map;
    }

    /**
     * @param array<string, array<string, mixed>> $flows
     * @param list<string> $prefix
     * @param array<string, string> $bindings
     * @param array<string, true> $stack
     */
    private static function enforceLimitsWalk(
        array $flows,
        string $flowId,
        array $prefix,
        int $depth,
        array $bindings,
        AssemblyLimits $limits,
        int &$routeNodes,
        int &$totalNodes,
        array &$stack,
        int &$maxDepthReached = 0,
        int &$maxStepsReached = 0,
    ): void {
        if (!isset($flows[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-composition');
        }
        if (isset($stack[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'composition-cycle');
        }
        $steps = $flows[$flowId]['steps'] ?? null;
        if (!is_array($steps)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-flow');
        }
        $stepCount = count($steps);
        if ($stepCount > $maxStepsReached) {
            $maxStepsReached = $stepCount;
        }
        if ($stepCount > $limits->maxStepsPerFlow) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }
        $stack[$flowId] = true;
        $childDepth = $depth + 1;
        if ($childDepth > $maxDepthReached) {
            $maxDepthReached = $childDepth;
        }
        if ($childDepth > $limits->maxOccurrenceDepth) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }

        foreach ($steps as $step) {
            if (!is_array($step)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            if (isset($step['capability']) && is_string($step['capability'])) {
                $kind = 'capability';
                $target = $step['capability'];
            } elseif (isset($step['composition']) && is_string($step['composition'])) {
                $kind = 'composition';
                $target = $step['composition'];
            } elseif (isset($step['intent']) && is_string($step['intent'])) {
                $kind = 'intent';
                $target = $step['intent'];
            } else {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            if ($kind === 'capability') {
                if ($routeNodes >= $limits->maxExpandedNodesPerRoute || $totalNodes >= $limits->maxTotalExpandedNodes) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                }
                ++$routeNodes;
                ++$totalNodes;
                continue;
            }
            if (!isset($step['id']) || !is_string($step['id']) || $step['id'] === '') {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            $childAt = [...$prefix, $step['id']];
            if ($kind === 'intent') {
                $pKey = implode("\0", $childAt);
                if (!isset($bindings[$pKey])) {
                    throw new CoreException(
                        CoreFailureReason::INVALID_DEFINITION,
                        'missing-occurrence-binding',
                        SetupDiagnostic::create(
                            code: 'missing-occurrence-binding',
                            compositionId: $flowId,
                            field: 'at',
                            occurrencePath: $childAt,
                        ),
                    );
                }
                $childId = $bindings[$pKey];
            } else {
                $childId = $target;
            }
            self::enforceLimitsWalk($flows, $childId, $childAt, $childDepth, $bindings, $limits, $routeNodes, $totalNodes, $stack, $maxDepthReached, $maxStepsReached);
        }

        unset($stack[$flowId]);
    }

    /**
     * @param array<string, array<string, mixed>> $flows
     * @param array<string, ContractSpec> $contracts
     * @param array<string, CapabilityDescriptor> $capabilities
     * @param array<string, string> $bindings
     * @param array<string, true> $usedBindings
     * @param list<array{0: string, 1: string, 2: list<string>, 3: list<string>}> $nodes
     * @param array<string, array{0: string, 1: array<string, string>}> $reachedSubs
     * @param list<string> $at
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, true> $stack
     * @return array<string, string>
     */
    private static function expandFlow(
        string $flowId,
        array $flows,
        array $contracts,
        array $capabilities,
        array $bindings,
        array &$usedBindings,
        array &$nodes,
        array &$reachedSubs,
        array $at,
        array $inOrigins,
        array $paramOrigins,
        array $stack,
    ): array {
        if (!isset($flows[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-composition');
        }
        if (isset($stack[$flowId])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'composition-cycle');
        }
        $stack[$flowId] = true;
        $flow = $flows[$flowId];
        $contractKey = $flow['contract'] ?? null;
        if (!is_string($contractKey) || !isset($contracts[$contractKey])) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
        }
        $contract = $contracts[$contractKey];
        $flowSteps = $flow['steps'] ?? null;
        if (!is_array($flowSteps)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'steps-not-list');
        }
        if ($flowSteps === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'steps-not-nonempty-list');
        }

        /** @var array<string, array<string, string>> $earlier */
        $earlier = [];

        foreach ($flowSteps as $step) {
            if (!is_array($step)
                || !isset($step['id']) || !is_string($step['id'])
                || !isset($step['inputs']) || !is_array($step['inputs'])
                || !isset($step['parameters']) || !is_array($step['parameters'])
            ) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step');
            }
            $stepId = $step['id'];
            if (isset($step['capability']) && is_string($step['capability'])) {
                $kind = 'capability';
                $target = $step['capability'];
            } elseif (isset($step['composition']) && is_string($step['composition'])) {
                $kind = 'composition';
                $target = $step['composition'];
            } elseif (isset($step['intent']) && is_string($step['intent'])) {
                $kind = 'intent';
                $target = $step['intent'];
            } else {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-kind');
            }
            $pos = [...$at, $stepId];

            if ($kind === 'capability') {
                $desc = $capabilities[$target]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-capability');
                $boundIn = self::resolveRawPortBindingList($step['inputs'], array_keys($desc->inputs), $inOrigins, $paramOrigins, $earlier);
                $boundParams = self::resolveRawPortBindingList($step['parameters'], array_keys($desc->parameters), $inOrigins, $paramOrigins, $earlier);
                $nodeKey = implode("\0", $pos);
                $nodes[] = [$nodeKey, $target, $boundIn, $boundParams];
                $stepOut = [];
                foreach (array_keys($desc->outputs) as $outPort) {
                    $stepOut[$outPort] = 'o' . $nodeKey . "\0" . $outPort;
                }
                $earlier[$stepId] = $stepOut;
                continue;
            }

            if ($kind === 'intent') {
                $pKey = implode("\0", $pos);
                if (!isset($bindings[$pKey])) {
                    throw new CoreException(
                        CoreFailureReason::INVALID_DEFINITION,
                        'missing-occurrence-binding',
                        SetupDiagnostic::create(
                            code: 'missing-occurrence-binding',
                            compositionId: $flowId,
                            field: 'at',
                            occurrencePath: $pos,
                        ),
                    );
                }
                $expectedContract = $contracts[$target]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
                $selectedFlowId = $bindings[$pKey];
                if (!isset($flows[$selectedFlowId]) || $flows[$selectedFlowId]['contract'] !== $target) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'selected-contract-mismatch');
                }
                $usedBindings[$pKey] = true;
                $childFlowId = $selectedFlowId;
                $childContract = $expectedContract;
            } else {
                if (!isset($flows[$target])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-composition');
                }
                $childFlowId = $target;
                $childContractId = $flows[$target]['contract'] ?? null;
                if (!is_string($childContractId) || !isset($contracts[$childContractId])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
                }
                $childContract = $contracts[$childContractId];
            }

            $slicedBindings = [];
            if ($bindings !== []) {
                $childPrefix = implode("\0", $pos) . "\0";
                $prefixLen = strlen($childPrefix);
                foreach ($bindings as $bKey => $bComp) {
                    if (str_starts_with($bKey, $childPrefix)) {
                        $slicedBindings[substr($bKey, $prefixLen)] = $bComp;
                    }
                }
            }
            $subKey = $childFlowId . "\0" . self::encodeTargetsKey($slicedBindings);
            $reachedSubs[$subKey] = [$childFlowId, $slicedBindings];
            $boundIn = self::resolveRawPortBindings($step['inputs'], array_keys($childContract->inputs), $inOrigins, $paramOrigins, $earlier);
            $boundParams = self::resolveRawPortBindings($step['parameters'], array_keys($childContract->parameters), $inOrigins, $paramOrigins, $earlier);

            $earlier[$stepId] = self::expandFlow(
                $childFlowId,
                $flows,
                $contracts,
                $capabilities,
                $bindings,
                $usedBindings,
                $nodes,
                $reachedSubs,
                $pos,
                $boundIn,
                $boundParams,
                $stack,
            );
        }

        $flowOutputs = $flow['outputs'] ?? null;
        if (!is_array($flowOutputs)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'flow-outputs-empty');
        }

        return self::resolveRawPortBindings($flowOutputs, array_keys($contract->outputs), $inOrigins, $paramOrigins, $earlier);
    }

    /**
     * @param array<mixed> $bindings Raw C2 binding collection (assoc port => ref or list of single-entry maps)
     * @param list<string> $expectedPorts
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, array<string, string>> $earlier
     * @return array<string, string>
     */
    private static function resolveRawPortBindings(
        array $bindings,
        array $expectedPorts,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): array {
        $lookup = self::rawBindingLookup($bindings, $expectedPorts);
        $resolved = [];
        foreach ($expectedPorts as $port) {
            if (!isset($lookup[$port]) || !is_array($lookup[$port])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-port-binding');
            }
            /** @var array<string, mixed> $ref */
            $ref = $lookup[$port];
            $resolved[$port] = self::resolveRawRefOrigin($ref, $inOrigins, $paramOrigins, $earlier);
        }

        return $resolved;
    }

    /**
     * Packed origin list aligned to expected port order (compact node representation).
     *
     * @param array<mixed> $bindings
     * @param list<string> $expectedPorts
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, array<string, string>> $earlier
     * @return list<string>
     */
    private static function resolveRawPortBindingList(
        array $bindings,
        array $expectedPorts,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): array {
        $lookup = self::rawBindingLookup($bindings, $expectedPorts);
        $resolved = [];
        foreach ($expectedPorts as $port) {
            if (!isset($lookup[$port]) || !is_array($lookup[$port])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-port-binding');
            }
            /** @var array<string, mixed> $ref */
            $ref = $lookup[$port];
            $resolved[] = self::resolveRawRefOrigin($ref, $inOrigins, $paramOrigins, $earlier);
        }

        return $resolved;
    }

    /**
     * @param array<mixed> $bindings
     * @param list<string> $expectedPorts
     * @return array<mixed>
     */
    private static function rawBindingLookup(array $bindings, array $expectedPorts): array
    {
        if (count($bindings) !== count($expectedPorts)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'port-binding-count-mismatch');
        }
        if ($bindings !== [] && array_is_list($bindings)) {
            $lookup = [];
            foreach ($bindings as $entry) {
                if (!is_array($entry)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-binding-entry');
                }
                $port = array_key_first($entry);
                if (!is_string($port)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-binding-entry');
                }
                $lookup[$port] = $entry[$port];
            }

            return $lookup;
        }

        return $bindings;
    }

    /**
     * @param array<string, mixed> $ref Raw C2 reference declaration
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, array<string, string>> $earlier
     * @return string Encoded origin: i<port>, p<port>, o<nodeKey>\0<outPort>, f<base>\0<field>
     */
    private static function resolveRawRefOrigin(
        array $ref,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): string {
        if (isset($ref['input']) && is_string($ref['input']) && count($ref) === 1) {
            return $inOrigins[$ref['input']]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input-port');
        }
        if (isset($ref['parameter']) && is_string($ref['parameter']) && count($ref) === 1) {
            return $paramOrigins[$ref['parameter']]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-parameter-port');
        }
        if (isset($ref['step'], $ref['output']) && is_string($ref['step']) && is_string($ref['output']) && count($ref) === 2) {
            return $earlier[$ref['step']][$ref['output']]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-or-future-output');
        }
        if (isset($ref['from'], $ref['field']) && is_array($ref['from']) && is_string($ref['field']) && count($ref) === 2) {
            /** @var array<string, mixed> $fromRef */
            $fromRef = $ref['from'];

            return 'f' . self::resolveRawRefOrigin($fromRef, $inOrigins, $paramOrigins, $earlier) . "\0" . $ref['field'];
        }

        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-kind');
    }

    /**
     * Multi-input DAG lineage + SecurityTier verifier.
     *
     * @param list<array{0: string, 1: string, 2: list<string>, 3: list<string>}> $nodes
     * @param array<string, string> $exports
     * @param array<string, CapabilityDescriptor> $capabilities
     * @param array<string, array<string, string>> $projections
     */
    private static function verifyRouteLineage(
        array $nodes,
        array $exports,
        ContractSpec $contract,
        array $capabilities,
        array $projections,
        string $policy,
        SecurityTier $maxSecurityTier,
    ): void {
        /** @var array<string, LineageFact> $rootInputFacts */
        $rootInputFacts = [];
        $rootInputIds = [];
        foreach ($contract->inputs as $port => $semType) {
            $tier = $contract->inputTiers[$port] ?? SecurityTier::PUBLIC_ONLY;
            if ($tier->exceeds($maxSecurityTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
            }
            $originId = 'in:' . $port;
            $rootInputIds[$port] = $originId;
            $rootInputFacts[$port] = new LineageFact(
                type: $semType,
                originId: $originId,
                sourceOrigins: [$originId],
                networkOrigins: [],
                sensitivity: $tier,
                subjectType: $contract->inputRequiredSubjects[$port] ?? null,
            );
        }

        /** @var array<string, LineageFact> $rootParamFacts */
        $rootParamFacts = [];
        $rootParamIds = [];
        foreach ($contract->parameters as $port => $semType) {
            $originId = 'param:' . $port;
            $rootParamIds[$port] = $originId;
            $netOrigins = $semType === 'network-context' ? [$originId] : [];
            $rootParamFacts[$port] = new LineageFact(
                type: $semType,
                originId: $originId,
                sourceOrigins: [],
                networkOrigins: $netOrigins,
                sensitivity: SecurityTier::PUBLIC_ONLY,
            );
        }

        /** @var array<string, array<string, LineageFact>> $produced */
        $produced = [];

        foreach ($nodes as $node) {
            $nodeKey = $node[0];
            if (isset($produced[$nodeKey])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-node-path');
            }
            $desc = $capabilities[$node[1]];

            $inFacts = [];
            $inIdx = 0;
            foreach ($desc->inputs as $port => $allowedTypes) {
                $fact = self::resolveFact($node[2][$inIdx], $rootInputFacts, $rootParamFacts, $produced, $projections);
                ++$inIdx;
                if (!isset($allowedTypes[$fact->type])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'incompatible-semantic-type');
                }
                $acceptedTier = $desc->inputTiers[$port] ?? SecurityTier::PUBLIC_ONLY;
                if ($fact->sensitivity->exceeds($acceptedTier) || $fact->sensitivity->exceeds($desc->securityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                $inFacts[$port] = $fact;
            }

            $paramFacts = [];
            $paramIdx = 0;
            foreach ($desc->parameters as $port => $allowedTypes) {
                $fact = self::resolveFact($node[3][$paramIdx], $rootInputFacts, $rootParamFacts, $produced, $projections);
                ++$paramIdx;
                if (!isset($allowedTypes[$fact->type])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'parameter-role-mismatch');
                }
                if ($fact->sensitivity->exceeds(SecurityTier::PUBLIC_ONLY) || $fact->sensitivity->exceeds($desc->securityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                $paramFacts[$port] = $fact;
            }

            $netOrigins = CoreGuards::mergeNetworkOrigins($inFacts, $paramFacts);
            if (count($netOrigins) > 1) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'mismatched-network-context');
            }

            $maxInTier = CoreGuards::maxFactSensitivity($inFacts, $paramFacts);
            if ($maxInTier->exceeds($desc->securityTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
            }
            $mergedSources = CoreGuards::mergeSourceOrigins($inFacts, $paramFacts);

            if ($desc->lineageTransfer !== null) {
                $transferFn = $desc->lineageTransfer;
                $derivedFacts = $transferFn($nodeKey, $inFacts, $paramFacts, $policy);
                if (!is_array($derivedFacts)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-lineage-transfer');
                }
            } else {
                $derivedFacts = [];
                foreach ($desc->outputs as $outPort => $outType) {
                    $declaredOutTier = $desc->outputTiers[$outPort] ?? SecurityTier::PUBLIC_ONLY;
                    $effectiveTier = SecurityTier::max($maxInTier, $declaredOutTier);
                    $derivedFacts[$outPort] = new LineageFact(
                        type: $outType,
                        originId: 'out:' . $nodeKey . ':' . $outPort,
                        sourceOrigins: $mergedSources,
                        networkOrigins: $netOrigins,
                        sensitivity: $effectiveTier,
                    );
                }
            }

            // Enforce output port completeness, declared type, and non-downgrading sensitivity invariant.
            $finalNodeFacts = [];
            foreach ($desc->outputs as $outPort => $expectedOutType) {
                $fact = $derivedFacts[$outPort]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-lineage-output');
                if (!$fact instanceof LineageFact || $fact->type !== $expectedOutType) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'lineage-output-type-mismatch');
                }
                $declaredOutTier = $desc->outputTiers[$outPort] ?? SecurityTier::PUBLIC_ONLY;
                if ($maxInTier->exceeds($fact->sensitivity)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                if ($declaredOutTier->exceeds($fact->sensitivity)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
                }
                if ($fact->sensitivity->exceeds($maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
                $finalNodeFacts[$outPort] = $fact;
            }
            $produced[$nodeKey] = $finalNodeFacts;
        }

        // Verify contract exports (semantic type + SecurityTier + optional contract verifier).
        $exportFacts = [];
        foreach ($contract->outputs as $port => $expectedType) {
            if (!isset($exports[$port])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-export');
            }
            $fact = self::resolveFact($exports[$port], $rootInputFacts, $rootParamFacts, $produced, $projections);
            if ($fact->type !== $expectedType) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'incompatible-export-type');
            }
            $allowedExportTier = $contract->outputTiers[$port] ?? SecurityTier::PUBLIC_ONLY;
            if ($fact->sensitivity->exceeds($allowedExportTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'sensitivity-leak');
            }
            $exportFacts[$port] = $fact;
        }

        if ($contract->exportVerifier !== null) {
            $verifier = $contract->exportVerifier;
            $verifier($exportFacts, $rootInputIds, $rootParamIds, $policy);
        }
    }

    /**
     * @param string $origin Encoded origin tuple
     * @param array<string, LineageFact> $rootInputs
     * @param array<string, LineageFact> $rootParams
     * @param array<string, array<string, LineageFact>> $produced
     * @param array<string, array<string, string>> $projections
     */
    private static function resolveFact(
        string $origin,
        array $rootInputs,
        array $rootParams,
        array $produced,
        array $projections,
    ): LineageFact {
        if ($origin === '') {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-origin-tag');
        }
        $tag = $origin[0];
        if ($tag === 'i') {
            $port = substr($origin, 1);

            return $rootInputs[$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input-port');
        }
        if ($tag === 'p') {
            $port = substr($origin, 1);

            return $rootParams[$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-parameter-port');
        }
        if ($tag === 'o') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-node-output');
            }
            $key = substr($origin, 1, $last - 1);
            $port = substr($origin, $last + 1);

            return $produced[$key][$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-node-output');
        }
        if ($tag === 'f') {
            $last = strrpos($origin, "\0");
            if ($last === false) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-field-projection');
            }
            $base = self::resolveFact(substr($origin, 1, $last - 1), $rootInputs, $rootParams, $produced, $projections);
            $field = substr($origin, $last + 1);
            $targetType = $projections[$base->type][$field]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-field-projection');

            return new LineageFact(
                type: $targetType,
                originId: $base->originId . '.' . $field,
                sourceOrigins: $base->sourceOrigins,
                networkOrigins: $base->networkOrigins,
                sensitivity: $base->sensitivity,
                subjectType: $base->subjectType,
                terminalPolicy: $base->terminalPolicy,
                tags: $base->tags,
            );
        }

        throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-origin-tag');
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
