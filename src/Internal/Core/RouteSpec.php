<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class RouteSpec
{
    public string $networkId;
    public string $policy;
    public string $rootFlow;
    public string $expectedBodyContract;
    /** @var list<array{at: list<string>, composition: string}> */
    public array $targets;
    /** @var \Closure|(array{0: class-string, 1: string}&callable)|null */
    public \Closure|array|null $entryAdapter;
    /** @var \Closure|(array{0: class-string, 1: string}&callable)|null */
    public \Closure|array|null $resultAdapter;

    /**
     * @param list<array{at: list<string>, composition: string}> $targets
     * @param \Closure|array<mixed>|null $entryAdapter
     * @param \Closure|array<mixed>|null $resultAdapter
     */
    public function __construct(
        string $networkId,
        string $policy,
        string $rootFlow,
        string $expectedBodyContract,
        #[\SensitiveParameter]
        array $targets = [],
        \Closure|array|null $entryAdapter = null,
        \Closure|array|null $resultAdapter = null,
    ) {
        $this->networkId = CoreIdentifiers::validateIdentifier($networkId, 'invalid-network-identifier');
        $this->policy = CoreIdentifiers::validateIdentifier($policy, 'invalid-policy-id');
        $this->rootFlow = CoreIdentifiers::validateIdentifier($rootFlow, 'invalid-flow-id');
        $this->expectedBodyContract = CoreIdentifiers::validateIdentifier($expectedBodyContract, 'invalid-contract-id');
        $this->targets = CoreDetacher::detachIfAliased($targets);
        $this->entryAdapter = $entryAdapter !== null ? CoreGuards::validateCallable($entryAdapter, 'invalid-entry-adapter') : null;
        $this->resultAdapter = $resultAdapter !== null ? CoreGuards::validateCallable($resultAdapter, 'invalid-result-adapter') : null;
    }

    public function routeKey(): string
    {
        return $this->networkId . '/' . $this->policy;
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
