<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\CoreGuards;
use PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder;

/**
 * @internal
 */
final readonly class BridgedSegwitV0Encoder implements SegwitV0KeyHashEncoder
{
    public string $label;

    public function __construct(private SegwitV0KeyHashEncoder $inner)
    {
        $this->label = CoreGuards::providerLabel($inner);
    }

    public function encode(
        mixed $hrp,
        #[\SensitiveParameter]
        mixed $program,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->encode($hrp, $program));
    }
}
