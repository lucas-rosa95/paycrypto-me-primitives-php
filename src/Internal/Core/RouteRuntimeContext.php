<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class RouteRuntimeContext
{
    /** @var array<string, mixed> */
    public array $meta;

    /**
     * @param array<string, ProtocolNetworkDefinition> $allNetworks
     * @param array<string, mixed> $meta
     */
    public function __construct(
        public ProtocolNetworkDefinition $network,
        public string $policy,
        public array $allNetworks,
        #[\SensitiveParameter]
        array $meta = [],
    ) {
        $this->meta = CoreDetacher::detachIfAliased($meta);
    }
}
