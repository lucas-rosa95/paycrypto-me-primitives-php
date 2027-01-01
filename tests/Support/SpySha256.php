<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Provider\Sha256;

final class SpySha256 implements Sha256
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

        return hash('sha256', $bytes, true);
    }
}
