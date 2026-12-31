<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class AssemblyLimits
{
    private function __construct(
        public int $maxFlows,
        public int $maxStepsPerFlow,
        public int $maxExpandedNodesPerRoute,
        public int $maxTotalExpandedNodes,
        public int $maxOccurrenceDepth,
    ) {}

    public static function fromValues(
        mixed $maxFlows,
        mixed $maxStepsPerFlow,
        mixed $maxExpandedNodesPerRoute,
        mixed $maxTotalExpandedNodes,
        mixed $maxOccurrenceDepth,
    ): self {
        if (!is_int($maxFlows) || $maxFlows <= 0
            || !is_int($maxStepsPerFlow) || $maxStepsPerFlow <= 0
            || !is_int($maxExpandedNodesPerRoute) || $maxExpandedNodesPerRoute <= 0
            || !is_int($maxTotalExpandedNodes) || $maxTotalExpandedNodes <= 0
            || !is_int($maxOccurrenceDepth) || $maxOccurrenceDepth <= 0
        ) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-assembly-limit');
        }
        if ($maxTotalExpandedNodes < $maxExpandedNodesPerRoute) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-assembly-limit');
        }

        return new self(
            $maxFlows,
            $maxStepsPerFlow,
            $maxExpandedNodesPerRoute,
            $maxTotalExpandedNodes,
            $maxOccurrenceDepth,
        );
    }

    public static function defaultLimits(): self
    {
        return new self(
            maxFlows: 32,
            maxStepsPerFlow: 64,
            maxExpandedNodesPerRoute: 128,
            maxTotalExpandedNodes: 512,
            maxOccurrenceDepth: 16,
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
