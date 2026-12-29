<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Failure\FailureReason;
use PayCryptoMe\Primitives\Failure\PrimitivesException;
use PayCryptoMe\Primitives\Provider\Ripemd160;

final class SpyRipemd160 implements Ripemd160
{
    public int $calls = 0;

    /** @var list<mixed> */
    public array $inputs = [];

    /**
     * @param ?\Closure(mixed): string $handler
     */
    public function __construct(
        private readonly ?\Closure $handler = null,
    ) {}

    public function hash(
        #[\SensitiveParameter]
        mixed $bytes,
    ): string {
        ++$this->calls;
        $this->inputs[] = $bytes;

        if ($this->handler !== null) {
            return ($this->handler)($bytes);
        }

        if (!is_string($bytes)) {
            throw new PrimitivesException(FailureReason::MALFORMED_INPUT);
        }

        return hash('ripemd160', $bytes, true);
    }
}
