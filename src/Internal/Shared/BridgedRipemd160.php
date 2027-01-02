<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\LabeledProvider;
use PayCryptoMe\Primitives\Provider\Ripemd160;

/**
 * @internal
 */
final readonly class BridgedRipemd160 implements Ripemd160, LabeledProvider
{
    public function __construct(private Ripemd160 $inner) {}

    public function providerLabel(): string
    {
        return $this->inner::class;
    }

    public function hash(
        #[\SensitiveParameter]
        string $bytes,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->hash($bytes));
    }
}
