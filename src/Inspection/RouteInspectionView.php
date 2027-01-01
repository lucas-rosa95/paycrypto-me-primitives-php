<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class RouteInspectionView
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';
    private const int MAX_IDENTIFIER_BYTES = 64;

    public string $routeKey;
    public string $networkId;
    public string $policy;
    public string $bodyContract;
    public string $rootFlow;
    public int $stepCount;
    /** @var list<StepInspectionView> */
    public array $steps;
    /** @var array<string, PortOrigin> */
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
        array $steps,
        array $outputs,
    ) {
        if (
            !self::isValidIdentifier($networkId)
            || !self::isValidIdentifier($policy)
            || $routeKey !== $networkId . '/' . $policy
            || !self::isValidIdentifier($bodyContract)
            || !self::isValidIdentifier($rootFlow)
            || $steps === []
            || !array_is_list($steps)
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

        $cleanOutputs = [];
        foreach ($outputs as $port => $origin) {
            if (!is_string($port) || !self::isValidIdentifier($port) || !$origin instanceof PortOrigin) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $cleanOutputs[$port] = $origin;
        }

        $this->routeKey = $routeKey;
        $this->networkId = $networkId;
        $this->policy = $policy;
        $this->bodyContract = $bodyContract;
        $this->rootFlow = $rootFlow;
        $this->stepCount = count($cleanSteps);
        $this->steps = $cleanSteps;
        $this->outputs = $cleanOutputs;
    }

    private static function isValidIdentifier(string $value): bool
    {
        return strlen($value) <= self::MAX_IDENTIFIER_BYTES
            && preg_match(self::IDENTIFIER_PATTERN, $value) === 1;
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
}
