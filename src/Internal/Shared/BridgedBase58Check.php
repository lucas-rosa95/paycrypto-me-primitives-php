<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\CoreGuards;
use PayCryptoMe\Primitives\Provider\Base58Check;

/**
 * @internal
 */
final readonly class BridgedBase58Check implements Base58Check
{
    public string $label;

    public function __construct(private Base58Check $inner)
    {
        $this->label = CoreGuards::providerLabel($inner);
    }

    public function decode(
        #[\SensitiveParameter]
        mixed $text,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->decode($text));
    }

    public function encode(
        #[\SensitiveParameter]
        mixed $payload,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->encode($payload));
    }
}
