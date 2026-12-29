<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\PointAdditionOutcome;
use PayCryptoMe\Primitives\Provider\Secp256k1PointOperations;

final class SpySecp256k1 implements Secp256k1PointOperations
{
    public int $admitCalls = 0;
    public int $addScalarCalls = 0;

    /** @var list<mixed> */
    public array $admitInputs = [];

    /** @var list<array{compressedPublicKey: mixed, tweak: mixed}> */
    public array $addScalarInputs = [];

    /**
     * @param ?\Closure(mixed, int): string $admitHandler
     * @param ?\Closure(mixed, mixed, int): PointAdditionOutcome $addScalarHandler
     */
    public function __construct(
        private readonly ?Secp256k1PointOperations $inner = null,
        private readonly ?\Closure $admitHandler = null,
        private readonly ?\Closure $addScalarHandler = null,
    ) {}

    public function admit(
        #[\SensitiveParameter]
        mixed $compressedPublicKey,
    ): string {
        ++$this->admitCalls;
        $this->admitInputs[] = $compressedPublicKey;

        if ($this->admitHandler !== null) {
            return ($this->admitHandler)($compressedPublicKey, $this->admitCalls);
        }

        if ($this->inner !== null) {
            return $this->inner->admit($compressedPublicKey);
        }

        if (!is_string($compressedPublicKey) || strlen($compressedPublicKey) !== 33) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return $compressedPublicKey;
    }

    public function addScalar(
        #[\SensitiveParameter]
        mixed $compressedPublicKey,
        #[\SensitiveParameter]
        mixed $tweak,
    ): PointAdditionOutcome {
        ++$this->addScalarCalls;
        $this->addScalarInputs[] = ['compressedPublicKey' => $compressedPublicKey, 'tweak' => $tweak];

        if ($this->addScalarHandler !== null) {
            return ($this->addScalarHandler)($compressedPublicKey, $tweak, $this->addScalarCalls);
        }

        if ($this->inner !== null) {
            return $this->inner->addScalar($compressedPublicKey, $tweak);
        }

        if (!is_string($compressedPublicKey) || strlen($compressedPublicKey) !== 33) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return PointAdditionOutcome::finite($compressedPublicKey);
    }
}
