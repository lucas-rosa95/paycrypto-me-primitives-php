<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\LabeledProvider;
use PayCryptoMe\Primitives\Provider\Sha256;

/**
 * @internal
 */
final readonly class BridgedSha256 implements Sha256, LabeledProvider
{
    public function __construct(private Sha256 $inner) {}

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
