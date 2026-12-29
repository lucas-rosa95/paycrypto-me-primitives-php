<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * Detached readonly inspection DTO for a single bound route.
 *
 * @internal
 */
final readonly class RouteInspectionView
{
    /** @var list<StepInspectionView> */
    public array $steps;
    /** @var array<string, mixed> */
    public array $outputs;

    /**
     * @param array<mixed> $steps
     * @param array<string, mixed> $outputs
     */
    public function __construct(
        public string $routeKey,
        public string $networkId,
        public string $policy,
        public string $bodyContract,
        public string $rootFlow,
        public int $stepCount,
        #[\SensitiveParameter]
        array $steps,
        #[\SensitiveParameter]
        array $outputs,
    ) {
        if (!array_is_list($steps) || $stepCount < 0 || $stepCount !== count($steps)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-steps');
        }
        $stepList = [];
        foreach ($steps as $stepView) {
            if (!$stepView instanceof StepInspectionView) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-step-inspection-view');
            }
            $stepList[] = $stepView;
        }
        $this->steps = $stepList;
        $this->outputs = CoreDetacher::detachIfAliased($outputs);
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
