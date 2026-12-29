<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Adapter\Runtime;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;

/**
 * @internal
 */
final readonly class PhpRuntimeEnvironmentCheck
{
    /**
     * @param ?\Closure(string): bool $extensionLoaded
     * @param ?\Closure(): list<string> $hashAlgos
     * @param ?\Closure(): list<string> $hmacAlgos
     */
    public function __construct(
        private ?\Closure $extensionLoaded = null,
        private ?\Closure $hashAlgos = null,
        private ?\Closure $hmacAlgos = null,
        private ?int $intSize = null,
    ) {}

    public static function verifyDefaultM06(): void
    {
        (new self())->verify();
    }

    public function verify(): void
    {
        $intSize = $this->intSize ?? PHP_INT_SIZE;
        $extLoaded = $this->extensionLoaded ?? static fn(string $ext): bool => extension_loaded($ext);
        $algos = $this->hashAlgos !== null ? ($this->hashAlgos)() : hash_algos();
        $hmacAlgos = $this->hmacAlgos !== null ? ($this->hmacAlgos)() : hash_hmac_algos();

        if (
            $intSize < 8
            || !$extLoaded('hash')
            || !$extLoaded('ctype')
            || !$extLoaded('gmp')
            || !in_array('sha256', $algos, true)
            || !in_array('ripemd160', $algos, true)
            || !in_array('sha512', $hmacAlgos, true)
        ) {
            throw new PrimitivesException(FailureReason::ENVIRONMENT_FAILURE);
        }
    }
}
