<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Tests\Support;

use PayCryptoMe\Primitives\Provider\SegwitV0KeyHashEncoder;

final class SpySegwitV0Encoder implements SegwitV0KeyHashEncoder
{
    public int $calls = 0;

    /**
     * @param ?\Closure(string, string): string $handler
     */
    public function __construct(
        private readonly ?\Closure $handler = null,
    ) {}

    public function encode(
        string $hrp,
        #[\SensitiveParameter]
        string $program,
    ): string {
        ++$this->calls;

        if ($this->handler !== null) {
            return ($this->handler)($hrp, $program);
        }

        return $hrp . '1q' . str_repeat('q', 38);
    }
}
