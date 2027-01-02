<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\LabeledProvider;
use PayCryptoMe\Primitives\Provider\HmacSha512;

/**
 * @internal
 */
final readonly class BridgedHmacSha512 implements HmacSha512, LabeledProvider
{
    public function __construct(private HmacSha512 $inner) {}

    public function providerLabel(): string
    {
        return $this->inner::class;
    }

    public function mac(
        #[\SensitiveParameter]
        string $key,
        #[\SensitiveParameter]
        string $data,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->mac($key, $data));
    }
}
