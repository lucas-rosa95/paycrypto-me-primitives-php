<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\CoreGuards;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Provider\Secp256k1PointOperations;

/**
 * @internal
 */
final readonly class BridgedSecp256k1 implements Secp256k1PointOperations
{
    public string $label;

    public function __construct(private Secp256k1PointOperations $inner)
    {
        $this->label = CoreGuards::providerLabel($inner);
    }

    public function admit(
        #[\SensitiveParameter]
        mixed $compressedPublicKey,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->admit($compressedPublicKey));
    }

    public function addScalar(
        #[\SensitiveParameter]
        mixed $compressedPublicKey,
        #[\SensitiveParameter]
        mixed $tweak,
    ): PointAdditionOutcome {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(
            static fn(): PointAdditionOutcome => $inner->addScalar($compressedPublicKey, $tweak),
        );
    }
}
