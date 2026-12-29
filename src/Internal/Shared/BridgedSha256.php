<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\CoreGuards;
use PayCryptoMe\Primitives\Provider\Sha256;

/**
 * @internal
 */
final readonly class BridgedSha256 implements Sha256
{
    public string $label;

    public function __construct(private Sha256 $inner)
    {
        $this->label = CoreGuards::providerLabel($inner);
    }

    public function hash(
        #[\SensitiveParameter]
        mixed $bytes,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->hash($bytes));
    }
}
