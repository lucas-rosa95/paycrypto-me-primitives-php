<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Shared;

use PayCryptoMe\Primitives\Internal\Core\LabeledProvider;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Provider\Secp256k1PointOperations;

/**
 * @internal
 */
final readonly class BridgedSecp256k1 implements Secp256k1PointOperations, LabeledProvider
{
    public function __construct(private Secp256k1PointOperations $inner) {}

    public function providerLabel(): string
    {
        return $this->inner::class;
    }

    public function admit(
        #[\SensitiveParameter]
        string $compressedPublicKey,
    ): string {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(static fn(): string => $inner->admit($compressedPublicKey));
    }

    public function addScalar(
        #[\SensitiveParameter]
        string $compressedPublicKey,
        #[\SensitiveParameter]
        string $tweak,
    ): PointAdditionOutcome {
        $inner = $this->inner;

        return CoreProviderBridge::invoke(
            static fn(): PointAdditionOutcome => $inner->addScalar($compressedPublicKey, $tweak),
        );
    }
}
