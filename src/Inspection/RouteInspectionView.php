<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Inspection;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

final readonly class RouteInspectionView implements \Serializable
{
    private const string IDENTIFIER_PATTERN = '/\A[A-Za-z\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}][A-Za-z0-9_\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{017F}]*\z/u';
    private const int MAX_IDENTIFIER_BYTES = 64;
    private const string CONTROL_CHAR_PATTERN = '/[\x00-\x1f\x7f]/';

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
            !self::isValidIdentifier($networkId)
            || !self::isValidIdentifier($policy)
            || $routeKey !== $networkId . '/' . $policy
            || !self::isValidIdentifier($bodyContract)
            || !self::isValidIdentifier($rootFlow)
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
        $this->outputs = self::detachOriginMap($outputs);
    }

    private static function isValidIdentifier(string $value): bool
    {
        return strlen($value) <= self::MAX_IDENTIFIER_BYTES
            && preg_match(self::IDENTIFIER_PATTERN, $value) === 1;
    }

    /**
     * @param array<mixed> $map
     * @return array<string, array<string, mixed>>
     */
    private static function detachOriginMap(array $map): array
    {
        $active = [];
        $clean = [];
        foreach ($map as $port => $desc) {
            if (!is_string($port) || !self::isValidIdentifier($port) || !is_array($desc) || $desc === []) {
                throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
            }
            $ref = \ReflectionReference::fromArrayElement($map, $port);
            $rid = null;
            if ($ref !== null) {
                $rid = $ref->getId();
                $active[$rid] = true;
            }
            /** @var array<string, mixed> $detachedDesc */
            $detachedDesc = self::detachScalarTree($desc, $active, 0, true);
            if ($rid !== null) {
                unset($active[$rid]);
            }
            $clean[$port] = $detachedDesc;
        }

        return $clean;
    }

    /**
     * @param array<string, true> $active
     */
    private static function detachScalarTree(
        mixed $node,
        array &$active,
        int $depth,
        bool $requireStringKeys = false,
    ): mixed {
        if ($depth > 32) {
            throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
        }
        if (is_array($node)) {
            $copy = [];
            foreach ($node as $k => $v) {
                if ($requireStringKeys && !is_string($k)) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                if (is_string($k) && ($k === '' || preg_match(self::CONTROL_CHAR_PATTERN, $k) === 1)) {
                    throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                }
                $ref = \ReflectionReference::fromArrayElement($node, $k);
                $rid = null;
                if ($ref !== null) {
                    $rid = $ref->getId();
                    if (isset($active[$rid])) {
                        throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
                    }
                    $active[$rid] = true;
                }
                $copy[$k] = self::detachScalarTree($v, $active, $depth + 1);
                if ($rid !== null) {
                    unset($active[$rid]);
                }
            }

            return $copy;
        }
        if (is_string($node) || is_int($node) || is_bool($node) || $node === null) {
            return $node;
        }

        throw new PrimitivesException(FailureReason::INTERNAL_FAILURE);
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
