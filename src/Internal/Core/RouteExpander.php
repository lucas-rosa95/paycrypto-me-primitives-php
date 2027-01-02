<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Route expansion, occurrence-path slicing, recursion/step-budget enforcement,
 * and compiled node frame construction over typed FlowDefinition graphs.
 *
 * @internal
 */
final readonly class RouteExpander
{
    /**
     * @return array<string, string>
     */
    public static function normalizeTargets(mixed $targets): array
    {
        if (!is_array($targets) || !array_is_list($targets)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-targets');
        }
        $map = [];
        foreach ($targets as $entry) {
            if (
                !is_array($entry)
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

    /** @param array<string, string> $sortedBindings */
    public static function encodeTargetsKey(array $sortedBindings): string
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
     * @return array{0: array<string, string>, 1: array<string, string>}
     */
    public static function rootOrigins(ContractSpec $contract): array
    {
        $inOrigins = [];
        foreach ($contract->inputs as $p => $_t) {
            $inOrigins[$p] = 'i' . $p;
        }
        $paramOrigins = [];
        foreach ($contract->parameters as $p => $_t) {
            $paramOrigins[$p] = 'p' . $p;
        }

        return [$inOrigins, $paramOrigins];
    }

    /**
     * @param array<string, FlowDefinition> $flows
     * @param list<string> $prefix
     * @param array<string, string> $bindings
     * @param array<string, true> $stack
     */
    public static function enforceLimitsWalk(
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
        $flow = $flows[$flowId];
        $stepCount = count($flow->steps);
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

        foreach ($flow->steps as $step) {
            if ($step->kind === 'capability') {
                if ($routeNodes >= $limits->maxExpandedNodesPerRoute || $totalNodes >= $limits->maxTotalExpandedNodes) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
                }
                ++$routeNodes;
                ++$totalNodes;
                continue;
            }
            $childAt = [...$prefix, $step->id];
            if ($step->kind === 'intent') {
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
                $childId = $step->target;
            }
            self::enforceLimitsWalk(
                $flows,
                $childId,
                $childAt,
                $childDepth,
                $bindings,
                $limits,
                $routeNodes,
                $totalNodes,
                $stack,
                $maxDepthReached,
                $maxStepsReached,
            );
        }

        unset($stack[$flowId]);
    }

    /**
     * @param array<string, FlowDefinition> $flows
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
    public static function expandFlow(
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
        $contract = $contracts[$flow->contract]
            ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');

        /** @var array<string, array<string, string>> $earlier */
        $earlier = [];

        foreach ($flow->steps as $step) {
            $pos = [...$at, $step->id];

            if ($step->kind === 'capability') {
                $desc = $capabilities[$step->target]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-capability');
                $boundIn = self::resolvePortBindingList($step->inputs, array_keys($desc->inputs), $inOrigins, $paramOrigins, $earlier);
                $boundParams = self::resolvePortBindingList($step->parameters, array_keys($desc->parameters), $inOrigins, $paramOrigins, $earlier);
                $nodeKey = implode("\0", $pos);
                $nodes[] = [$nodeKey, $step->target, $boundIn, $boundParams];
                $stepOut = [];
                foreach (array_keys($desc->outputs) as $outPort) {
                    $stepOut[$outPort] = 'o' . $nodeKey . "\0" . $outPort;
                }
                $earlier[$step->id] = $stepOut;
                continue;
            }

            if ($step->kind === 'intent') {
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
                $expectedContract = $contracts[$step->target]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
                $selectedFlowId = $bindings[$pKey];
                if (!isset($flows[$selectedFlowId]) || $flows[$selectedFlowId]->contract !== $step->target) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'selected-contract-mismatch');
                }
                $usedBindings[$pKey] = true;
                $childFlowId = $selectedFlowId;
                $childContract = $expectedContract;
            } else {
                if (!isset($flows[$step->target])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-composition');
                }
                $childFlowId = $step->target;
                $childContract = $contracts[$flows[$step->target]->contract]
                    ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-contract');
            }

            $slicedBindings = self::sliceBindings($bindings, $pos);
            $subKey = $childFlowId . "\0" . self::encodeTargetsKey($slicedBindings);
            $reachedSubs[$subKey] = [$childFlowId, $slicedBindings];
            $boundIn = self::resolvePortBindings($step->inputs, array_keys($childContract->inputs), $inOrigins, $paramOrigins, $earlier);
            $boundParams = self::resolvePortBindings($step->parameters, array_keys($childContract->parameters), $inOrigins, $paramOrigins, $earlier);

            $earlier[$step->id] = self::expandFlow(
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

        return self::resolvePortBindings($flow->outputs, array_keys($contract->outputs), $inOrigins, $paramOrigins, $earlier);
    }

    /**
     * @param array<string, string> $bindings
     * @param list<string> $pos
     * @return array<string, string>
     */
    private static function sliceBindings(array $bindings, array $pos): array
    {
        if ($bindings === []) {
            return [];
        }
        $slicedBindings = [];
        $childPrefix = implode("\0", $pos) . "\0";
        $prefixLen = strlen($childPrefix);
        foreach ($bindings as $bKey => $bComp) {
            if (str_starts_with($bKey, $childPrefix)) {
                $slicedBindings[substr($bKey, $prefixLen)] = $bComp;
            }
        }

        return $slicedBindings;
    }

    /**
     * @param array<string, OriginRef> $bindings
     * @param list<string> $expectedPorts
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, array<string, string>> $earlier
     * @return array<string, string>
     */
    private static function resolvePortBindings(
        array $bindings,
        array $expectedPorts,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): array {
        if (count($bindings) !== count($expectedPorts)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'port-binding-count-mismatch');
        }
        $resolved = [];
        foreach ($expectedPorts as $port) {
            $ref = $bindings[$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-port-binding');
            $resolved[$port] = self::resolveOriginRef($ref, $inOrigins, $paramOrigins, $earlier);
        }

        return $resolved;
    }

    /**
     * Packed origin list aligned to expected port order (compact node representation).
     *
     * @param array<string, OriginRef> $bindings
     * @param list<string> $expectedPorts
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, array<string, string>> $earlier
     * @return list<string>
     */
    private static function resolvePortBindingList(
        array $bindings,
        array $expectedPorts,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): array {
        if (count($bindings) !== count($expectedPorts)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'port-binding-count-mismatch');
        }
        $resolved = [];
        foreach ($expectedPorts as $port) {
            $ref = $bindings[$port]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'missing-port-binding');
            $resolved[] = self::resolveOriginRef($ref, $inOrigins, $paramOrigins, $earlier);
        }

        return $resolved;
    }

    /**
     * @param array<string, string> $inOrigins
     * @param array<string, string> $paramOrigins
     * @param array<string, array<string, string>> $earlier
     * @return string Encoded origin: i<port>, p<port>, o<nodeKey>\0<outPort>, f<base>\0<field>
     */
    private static function resolveOriginRef(
        OriginRef $ref,
        array $inOrigins,
        array $paramOrigins,
        array $earlier,
    ): string {
        if ($ref->kind === 'input') {
            $name = $ref->name ?? '';

            return $inOrigins[$name]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-input-port');
        }
        if ($ref->kind === 'parameter') {
            $name = $ref->name ?? '';

            return $paramOrigins[$name]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-parameter-port');
        }
        if ($ref->kind === 'step') {
            $stepName = $ref->name ?? '';
            $outPort = $ref->output ?? '';

            return $earlier[$stepName][$outPort]
                ?? throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-or-future-output');
        }
        if ($ref->base === null || $ref->field === null) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'unknown-reference-kind');
        }

        return 'f' . self::resolveOriginRef($ref->base, $inOrigins, $paramOrigins, $earlier) . "\0" . $ref->field;
    }
}
