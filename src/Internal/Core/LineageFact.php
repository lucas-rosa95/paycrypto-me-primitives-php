<?php

declare(strict_types=1);

namespace PayCryptoMe\Primitives\Internal\Core;

/**
 * @internal
 */
final readonly class LineageFact
{
    /** @var list<string> */
    public array $sourceOrigins;
    /** @var list<string> */
    public array $networkOrigins;
    /** @var array<string, mixed> */
    public array $tags;

    /**
     * @param list<string> $sourceOrigins
     * @param list<string> $networkOrigins
     * @param array<string, mixed> $tags
     */
    public function __construct(
        public string $type,
        public string $originId,
        #[\SensitiveParameter]
        array $sourceOrigins,
        #[\SensitiveParameter]
        array $networkOrigins,
        public SecurityTier $sensitivity = SecurityTier::PUBLIC_ONLY,
        public ?string $subjectType = null,
        public ?string $terminalPolicy = null,
        #[\SensitiveParameter]
        array $tags = [],
    ) {
        $this->sourceOrigins = CoreDetacher::detachIfAliased($sourceOrigins);
        $this->networkOrigins = CoreDetacher::detachIfAliased($networkOrigins);
        $this->tags = CoreDetacher::detachIfAliased($tags);
    }

    /** @return array<string, mixed> */
    public function __serialize(): array
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \BadMethodCallException('Serialization is disabled for immutable Primitives values.');
    }
}
