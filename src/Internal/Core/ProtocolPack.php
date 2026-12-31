<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class ProtocolPack
{
    public string $protocolId;
    public string $revisionId;
    public SecurityTier $maxSecurityTier;
    public NetworkSchema $networkSchema;
    /** @var list<ProtocolNetworkDefinition> */
    public array $networks;
    /** @var array<string, CapabilityDescriptor> */
    public array $capabilities;
    /** @var array<string, ContractSpec> */
    public array $contracts;
    /** @var array<string, array<string, string>> */
    public array $projections;
    /** @var array<mixed> */
    public array $flows;
    /** @var list<RouteSpec> */
    public array $routeSpecs;
    /** @var array<string, class-string> */
    public array $requiredProviderContracts;
    public ?string $preludeLabel;

    /**
     * @param array<mixed> $networks
     * @param array<mixed> $capabilities
     * @param array<mixed> $contracts
     * @param array<mixed> $projections
     * @param array<mixed> $flows
     * @param array<mixed> $routeSpecs
     * @param array<string, class-string> $requiredProviderContracts
     */
    public function __construct(
        string $protocolId,
        string $revisionId,
        SecurityTier $maxSecurityTier,
        NetworkSchema $networkSchema,
        array $networks,
        array $capabilities,
        array $contracts,
        array $projections,
        #[\SensitiveParameter]
        array $flows,
        array $routeSpecs,
        array $requiredProviderContracts,
        ?string $preludeLabel = null,
    ) {
        $this->protocolId = CoreIdentifiers::validateIdentifier($protocolId, 'invalid-protocol-id');
        $this->revisionId = CoreIdentifiers::validateIdentifier($revisionId, 'invalid-revision-id');
        $this->maxSecurityTier = $maxSecurityTier;
        $this->networkSchema = $networkSchema;

        if ($networks === [] || !array_is_list($networks)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-pack-networks');
        }
        $cleanNetworks = [];
        foreach ($networks as $net) {
            if (!$net instanceof ProtocolNetworkDefinition) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-network-definition');
            }
            $cleanNetworks[] = $net;
        }
        $this->networks = $cleanNetworks;

        $capMap = [];
        foreach ($capabilities as $cap) {
            if (!$cap instanceof CapabilityDescriptor) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-capability-descriptor');
            }
            if (isset($capMap[$cap->id])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-capability');
            }
            $capMap[$cap->id] = $cap;
        }
        $this->capabilities = $capMap;

        $contractMap = [];
        foreach ($contracts as $c) {
            if (!$c instanceof ContractSpec) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-contract-spec');
            }
            if (isset($contractMap[$c->id])) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'duplicate-contract');
            }
            $contractMap[$c->id] = $c;
        }
        $this->contracts = $contractMap;

        if ($routeSpecs === [] || !array_is_list($routeSpecs)) {
            throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'routes-not-nonempty-list');
        }
        $cleanRoutes = [];
        foreach ($routeSpecs as $spec) {
            if (!$spec instanceof RouteSpec) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-route-spec');
            }
            $cleanRoutes[] = $spec;
        }

        $cleanProjections = [];
        foreach ($projections as $sourceType => $fieldMap) {
            $validSourceType = CoreIdentifiers::validateIdentifier($sourceType, 'invalid-projection-type');
            if (!is_array($fieldMap)) {
                throw new CoreException(CoreFailureReason::INVALID_DEFINITION, 'invalid-projection-map');
            }
            $cleanFields = [];
            foreach ($fieldMap as $fieldName => $targetType) {
                $validFieldName = CoreIdentifiers::validateIdentifier($fieldName, 'invalid-projection-field');
                $validTargetType = CoreIdentifiers::validateIdentifier($targetType, 'invalid-projection-target');
                $cleanFields[$validFieldName] = $validTargetType;
            }
            $cleanProjections[$validSourceType] = $cleanFields;
        }

        $this->projections = $cleanProjections;
        $this->flows = CoreDetacher::detachIfAliased($flows);
        $this->routeSpecs = $cleanRoutes;
        $this->requiredProviderContracts = CoreDetacher::detachIfAliased($requiredProviderContracts);
        $this->preludeLabel = $preludeLabel !== null ? CoreIdentifiers::validateIdentifier($preludeLabel, 'invalid-prelude-label') : null;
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
