<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class RouteInspectionView implements \Serializable
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';

    public string $routeKey;
    public string $networkId;
    public string $policy;
    public string $bodyContract;
    public string $rootFlow;
    public int $stepCount;
    /** @var list<StepInspectionView> */
    public array $steps;
    /** @var array<string, array<string, mixed>> */
    public array $outputs;

    /**
     * @param array<mixed> $steps
     * @param array<mixed> $outputs
     */
    public function __construct(
        string $routeKey,
        string $networkId,
        string $policy,
        string $bodyContract,
        string $rootFlow,
        int $stepCount,
        array $steps,
        array $outputs,
    ) {
        if (
            preg_match(self::IDENTIFIER_PATTERN, $networkId) !== 1
            || preg_match(self::IDENTIFIER_PATTERN, $policy) !== 1
            || $routeKey !== $networkId . '/' . $policy
            || preg_match(self::IDENTIFIER_PATTERN, $bodyContract) !== 1
            || preg_match(self::IDENTIFIER_PATTERN, $rootFlow) !== 1
            || $stepCount < 1
            || !array_is_list($steps)
            || $stepCount !== count($steps)
            || $outputs === []
        ) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }

        $cleanSteps = [];
        foreach ($steps as $idx => $step) {
            if (!$step instanceof StepInspectionView || $step->index !== $idx) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanSteps[] = $step;
        }

        $this->routeKey = $routeKey;
        $this->networkId = $networkId;
        $this->policy = $policy;
        $this->bodyContract = $bodyContract;
        $this->rootFlow = $rootFlow;
        $this->stepCount = $stepCount;
        $this->steps = $cleanSteps;
        $this->outputs = StepInspectionView::detachOriginMap($outputs);
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('RouteInspectionView cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('RouteInspectionView cannot be unserialized.');
    }

    public function serialize(): ?string
    {
        throw new \BadMethodCallException('RouteInspectionView cannot be serialized.');
    }

    public function unserialize(string $data): void
    {
        throw new \BadMethodCallException('RouteInspectionView cannot be unserialized.');
    }
}
