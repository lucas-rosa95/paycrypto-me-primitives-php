<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class VerifiedFlowCatalogue
{
    /** @var array<string, true> */
    private const array ALLOWED_FLOW_KEYS = [
        'id' => true,
        'contract' => true,
        'steps' => true,
        'outputs' => true,
    ];

    /** @var array<string, true> */
    private const array ALLOWED_STEP_KEYS = [
        'id' => true,
        'inputs' => true,
        'parameters' => true,
        'capability' => true,
        'composition' => true,
        'intent' => true,
    ];

    /**
     * @param array<string, ProtocolNetworkDefinition> $networksById
     * @param array<string, FlowDefinition> $indexedFlows
     * @param array<string, array<string, string>> $projections
     */
    private function __construct(
        public ProtocolPack $pack,
        public string $catalogueDigest,
        public array $networksById,
        public array $indexedFlows,
        public array $projections,
    ) {}

    public static function fromPack(ProtocolPack $pack, ?AssemblyLimits $limits = null): self
    {
        $effectiveLimits = $limits ?? AssemblyLimits::defaultLimits();

        if ($pack->flows === [] || !array_is_list($pack->flows)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'flows-not-nonempty-list');
        }
        if (count($pack->flows) > $effectiveLimits->maxFlows) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'resource-limit-exceeded');
        }

        // 1. Validate security tiers on all pack contracts and capabilities against pack maxSecurityTier.
        foreach ($pack->contracts as $contract) {
            foreach ($contract->inputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
            foreach ($contract->outputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
        }
        foreach ($pack->capabilities as $cap) {
            if ($cap->securityTier->exceeds($pack->maxSecurityTier)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
            }
            foreach ($cap->inputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
            foreach ($cap->outputTiers as $tier) {
                if ($tier->exceeds($pack->maxSecurityTier)) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'security-tier-violation');
                }
            }
        }

        // 2. Index networks (unique identifiers).
        $networksById = [];
        foreach ($pack->networks as $net) {
            if (isset($networksById[$net->identifier])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-network');
            }
            $networksById[$net->identifier] = $net;
        }

        // 3. Parse, validate, and hash flows ONCE in declaration order into typed FlowDefinition DTOs.
        $indexedFlows = [];
        $digestCtx = hash_init('sha256');
        hash_update($digestCtx, $pack->protocolId . "\0" . $pack->revisionId . "\0");
        foreach ($pack->flows as $flowIdx => $rawFlow) {
            $entryOrdinal = $flowIdx + 1;
            $flow = self::parseFlow($rawFlow, $pack->contracts, $effectiveLimits->maxStepsPerFlow, $entryOrdinal);
            $id = $flow->id;
            if (isset($indexedFlows[$id])) {
                // Collision-only linear scan for first 1-based entry index (zero happy-path cost).
                $firstIdx = array_search($id, array_keys($indexedFlows), true);

                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'duplicate-flow',
                    SetupDiagnostic::create(
                        code: 'duplicate-flow',
                        compositionId: $id,
                        field: 'id',
                        entryIndex: is_int($firstIdx) ? $firstIdx + 1 : 1,
                        duplicateEntryIndex: $entryOrdinal,
                    ),
                );
            }
            $indexedFlows[$id] = $flow;
            self::hashFlow($digestCtx, $flow);
        }
        $catalogueDigest = hash_final($digestCtx);

        // 4. Build combined projection map (pack projections + network schema projected fields).
        $projections = $pack->projections;
        if ($pack->networkSchema->projectedParameterTypes !== []) {
            $existingNetProj = $projections['network-context'] ?? [];
            $projections['network-context'] = $existingNetProj + $pack->networkSchema->projectedParameterTypes;
        }

        return new self($pack, $catalogueDigest, $networksById, $indexedFlows, $projections);
    }

    /**
     * Parses and validates a raw flow declaration once in exact parse order into a typed FlowDefinition.
     *
     * @param array<string, ContractSpec> $contracts
     */
    private static function parseFlow(mixed $rawFlow, array $contracts, int $maxSteps, int $entryOrdinal = 1): FlowDefinition
    {
        if (!is_array($rawFlow)) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'flow-not-array',
                SetupDiagnostic::create(code: 'flow-not-array', entryIndex: $entryOrdinal),
            );
        }
        $rawId = $rawFlow['id'] ?? null;
        try {
            $flowId = CoreIdentifiers::validateIdentifier($rawId, 'invalid-flow-id');
        } catch (CoreException) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'invalid-flow-id',
                SetupDiagnostic::create(
                    code: 'invalid-flow-id',
                    compositionId: is_string($rawId) ? $rawId : null,
                    field: 'id',
                    entryIndex: $entryOrdinal,
                ),
            );
        }
        foreach (array_keys($rawFlow) as $flowKey) {
            if (!is_string($flowKey) || !isset(self::ALLOWED_FLOW_KEYS[$flowKey])) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'unknown-flow-field',
                    SetupDiagnostic::create(
                        code: 'unknown-flow-field',
                        compositionId: $flowId,
                        entryIndex: $entryOrdinal,
                    ),
                );
            }
        }
        $contractId = CoreIdentifiers::validateIdentifier($rawFlow['contract'] ?? null, 'invalid-contract-id');
        if (!isset($contracts[$contractId])) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'unknown-contract',
                SetupDiagnostic::create(code: 'unknown-contract', compositionId: $flowId, field: 'contract', entryIndex: $entryOrdinal),
            );
        }
        $steps = $rawFlow['steps'] ?? null;
        if (!is_array($steps) || !array_is_list($steps)) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'steps-not-list',
                SetupDiagnostic::create(code: 'steps-not-list', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal),
            );
        }
        if ($steps === []) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'steps-not-nonempty-list',
                SetupDiagnostic::create(code: 'steps-not-nonempty-list', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal),
            );
        }
        if (count($steps) > $maxSteps) {
            throw new CoreException(
                CoreFailureReason::INVALID_DEFINITION,
                'resource-limit-exceeded',
                SetupDiagnostic::create(code: 'resource-limit-exceeded', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal),
            );
        }
        $seenSteps = [];
        $parsedSteps = [];
        foreach ($steps as $stepIdx => $rawStep) {
            $stepOrdinal = $stepIdx + 1;
            if (!is_array($rawStep)) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'step-not-array',
                    SetupDiagnostic::create(code: 'step-not-array', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal, stepOrdinal: $stepOrdinal),
                );
            }
            foreach (array_keys($rawStep) as $stepKey) {
                if (!is_string($stepKey) || !isset(self::ALLOWED_STEP_KEYS[$stepKey])) {
                    throw new CoreException(
                        CoreFailureReason::INVALID_DEFINITION,
                        'unknown-step-field',
                        SetupDiagnostic::create(
                            code: 'unknown-step-field',
                            compositionId: $flowId,
                            field: 'steps',
                            entryIndex: $entryOrdinal,
                            stepOrdinal: $stepOrdinal,
                        ),
                    );
                }
            }
            if (
                !array_key_exists('inputs', $rawStep) || !is_array($rawStep['inputs'])
                || !array_key_exists('parameters', $rawStep) || !is_array($rawStep['parameters'])
            ) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'invalid-step-bindings',
                    SetupDiagnostic::create(code: 'invalid-step-bindings', compositionId: $flowId, field: 'steps', entryIndex: $entryOrdinal, stepOrdinal: $stepOrdinal),
                );
            }
            $stepId = CoreIdentifiers::validateIdentifier($rawStep['id'] ?? null, 'invalid-step-id');
            if (isset($seenSteps[$stepId])) {
                throw new CoreException(
                    CoreFailureReason::INVALID_DEFINITION,
                    'duplicate-step',
                    SetupDiagnostic::create(code: 'duplicate-step', compositionId: $flowId, field: 'id', entryIndex: $entryOrdinal, stepOrdinal: $stepOrdinal),
                );
            }
            $seenSteps[$stepId] = true;

            $stepKind = null;
            $stepTarget = null;
            $kinds = 0;
            foreach (['capability', 'composition', 'intent'] as $k) {
                if (array_key_exists($k, $rawStep)) {
                    ++$kinds;
                    $stepKind = $k;
                    $stepTarget = CoreIdentifiers::validateIdentifier($rawStep[$k], 'invalid-step-target');
                }
            }
            if ($kinds !== 1 || $stepKind === null || $stepTarget === null) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-kind');
            }
            $parsedInputs = self::parseBindings($rawStep['inputs']);
            $parsedParams = self::parseBindings($rawStep['parameters']);
            $parsedSteps[] = new StepDefinition($stepId, $stepKind, $stepTarget, $parsedInputs, $parsedParams);
        }

        $parsedOutputs = self::parseBindings($rawFlow['outputs'] ?? null);
        if ($parsedOutputs === []) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'flow-outputs-empty');
        }

        return new FlowDefinition($flowId, $contractId, $parsedSteps, $parsedOutputs);
    }

    /**
     * @return array<string, OriginRef>
     */
    private static function parseBindings(mixed $raw): array
    {
        if (!is_array($raw)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'bindings-not-array');
        }
        if ($raw === []) {
            return [];
        }
        $parsed = [];
        if (array_is_list($raw)) {
            foreach ($raw as $entry) {
                if (!is_array($entry) || count($entry) !== 1) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'malformed-binding-entry');
                }
                $port = array_key_first($entry);
                $pName = CoreIdentifiers::validateIdentifier($port, 'invalid-port-name');
                if (isset($parsed[$pName])) {
                    throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-port-binding');
                }
                $parsed[$pName] = OriginRef::fromRaw($entry[$port]);
            }

            return $parsed;
        }
        foreach ($raw as $port => $ref) {
            $pName = CoreIdentifiers::validateIdentifier($port, 'invalid-port-name');
            $parsed[$pName] = OriginRef::fromRaw($ref);
        }

        return $parsed;
    }

    private static function hashFlow(\HashContext $ctx, FlowDefinition $flow): void
    {
        hash_update($ctx, "F\0" . $flow->id . "\0" . $flow->contract . "\0" . count($flow->steps) . "\0" . count($flow->outputs) . "\0");
        foreach ($flow->steps as $step) {
            hash_update($ctx, "S\0" . $step->id . "\0" . $step->kind . "\0" . $step->target . "\0" . count($step->inputs) . "\0" . count($step->parameters) . "\0");
            self::hashBindings($ctx, 'I', $step->inputs);
            self::hashBindings($ctx, 'P', $step->parameters);
        }
        self::hashBindings($ctx, 'O', $flow->outputs);
    }

    /** @param array<string, OriginRef> $bindings */
    private static function hashBindings(\HashContext $ctx, string $prefix, array $bindings): void
    {
        foreach ($bindings as $port => $ref) {
            hash_update($ctx, $prefix . "\0" . $port . "\0");
            $ref->updateHash($ctx);
        }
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
