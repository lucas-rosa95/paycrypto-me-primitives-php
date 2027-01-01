<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Provider\Ripemd160;

final class SpyRipemd160 implements Ripemd160
{
    public int $calls = 0;

    /** @var list<string> */
    public array $inputs = [];

    /**
     * @param ?\Closure(string): string $handler
     */
    public function __construct(
        private readonly ?\Closure $handler = null,
    ) {}

    public function hash(
        #[\SensitiveParameter]
        string $bytes,
    ): string {
        ++$this->calls;
        $this->inputs[] = $bytes;

        if ($this->handler !== null) {
            return ($this->handler)($bytes);
        }

        return hash('ripemd160', $bytes, true);
    }
}
