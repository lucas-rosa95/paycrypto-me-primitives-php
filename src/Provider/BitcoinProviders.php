<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Provider;

use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeEnvironmentCheck;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeHmacSha512;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeRipemd160;
use PayCryptoMe\Primitives\Internal\Adapter\Runtime\PhpRuntimeSha256;
use PayCryptoMe\Primitives\Internal\Adapter\Simplito\SimplitoSecp256k1Adapter;
use PayCryptoMe\Primitives\Internal\Adapter\Tuupola\TuupolaBase58CheckAdapter;

final readonly class BitcoinProviders
{
    private function __construct(
        private Sha256 $sha256,
        private Ripemd160 $ripemd160,
        private HmacSha512 $hmacSha512,
        private Secp256k1PointOperations $secp256k1,
        private Base58Check $base58Check,
        private ?SegwitV0KeyHashEncoder $segwitV0KeyHashEncoder,
    ) {}

    /**
     * Builds the default M06 provider bundle backed by the PHP runtime hash extension, secp256k1, and Base58Check adapters.
     *
     * @throws PrimitivesException ENVIRONMENT_FAILURE when required runtime extensions, hash algorithms, or vendor libraries are unavailable.
     */
    public static function default(): self
    {
        PhpRuntimeEnvironmentCheck::verifyDefaultM06();
        SimplitoSecp256k1Adapter::assertAvailable();
        TuupolaBase58CheckAdapter::assertAvailable();

        return new self(
            new PhpRuntimeSha256(),
            new PhpRuntimeRipemd160(),
            new PhpRuntimeHmacSha512(),
            new SimplitoSecp256k1Adapter(),
            new TuupolaBase58CheckAdapter(),
            null,
        );
    }

    public static function explicit(
        Sha256 $sha256,
        Ripemd160 $ripemd160,
        HmacSha512 $hmacSha512,
        Secp256k1PointOperations $secp256k1,
        Base58Check $base58Check,
    ): self {
        return new self($sha256, $ripemd160, $hmacSha512, $secp256k1, $base58Check, null);
    }

    public function withSha256(Sha256 $provider): self
    {
        return new self(
            $provider,
            $this->ripemd160,
            $this->hmacSha512,
            $this->secp256k1,
            $this->base58Check,
            $this->segwitV0KeyHashEncoder,
        );
    }

    public function withRipemd160(Ripemd160 $provider): self
    {
        return new self(
            $this->sha256,
            $provider,
            $this->hmacSha512,
            $this->secp256k1,
            $this->base58Check,
            $this->segwitV0KeyHashEncoder,
        );
    }

    public function withHmacSha512(HmacSha512 $provider): self
    {
        return new self(
            $this->sha256,
            $this->ripemd160,
            $provider,
            $this->secp256k1,
            $this->base58Check,
            $this->segwitV0KeyHashEncoder,
        );
    }

    public function withSecp256k1(Secp256k1PointOperations $provider): self
    {
        return new self(
            $this->sha256,
            $this->ripemd160,
            $this->hmacSha512,
            $provider,
            $this->base58Check,
            $this->segwitV0KeyHashEncoder,
        );
    }

    public function withBase58Check(Base58Check $provider): self
    {
        return new self(
            $this->sha256,
            $this->ripemd160,
            $this->hmacSha512,
            $this->secp256k1,
            $provider,
            $this->segwitV0KeyHashEncoder,
        );
    }

    public function withSegwitV0KeyHashEncoder(?SegwitV0KeyHashEncoder $provider): self
    {
        return new self(
            $this->sha256,
            $this->ripemd160,
            $this->hmacSha512,
            $this->secp256k1,
            $this->base58Check,
            $provider,
        );
    }

    public function sha256(): Sha256
    {
        return $this->sha256;
    }

    public function ripemd160(): Ripemd160
    {
        return $this->ripemd160;
    }

    public function hmacSha512(): HmacSha512
    {
        return $this->hmacSha512;
    }

    public function secp256k1(): Secp256k1PointOperations
    {
        return $this->secp256k1;
    }

    public function base58Check(): Base58Check
    {
        return $this->base58Check;
    }

    public function segwitV0KeyHashEncoder(): ?SegwitV0KeyHashEncoder
    {
        return $this->segwitV0KeyHashEncoder;
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('BitcoinProviders cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('BitcoinProviders cannot be unserialized.');
    }
}
