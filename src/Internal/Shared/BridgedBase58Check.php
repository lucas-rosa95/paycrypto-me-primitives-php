<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\LabeledProvider;
use PayCryptoMe\Primitives\Provider\Base58Check;

/**
 * @internal
 */
final readonly class BridgedBase58Check implements Base58Check, LabeledProvider
{
    public function __construct(private Base58Check $inner) {}

    public function providerLabel(): string
    {
        return $this->inner::class;
    }

    public function decode(
        #[\SensitiveParameter]
        string $text,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->decode($text));
    }

    public function encode(
        #[\SensitiveParameter]
        string $payload,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->encode($payload));
    }
}
