<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\LabeledProvider;
use PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder;

/**
 * @internal
 */
final readonly class BridgedSegwitV0Encoder implements SegwitV0KeyHashEncoder, LabeledProvider
{
    public function __construct(private SegwitV0KeyHashEncoder $inner) {}

    public function providerLabel(): string
    {
        return $this->inner::class;
    }

    public function encode(
        string $hrp,
        #[\SensitiveParameter]
        string $program,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->encode($hrp, $program));
    }
}
