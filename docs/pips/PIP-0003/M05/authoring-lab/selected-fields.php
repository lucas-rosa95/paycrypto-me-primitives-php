<?php
declare(strict_types=1);

namespace M05C2Lab;

function keyedTargetStep(
    mixed $entry, callable $readLinks, ?string $flow = null,
    ?int $stepIndex = null, ?int $catalogueIndex = null,
): array {
    $step = mapFields($entry, ['id', 'inputs', 'parameters'], ['capability', 'composition', 'intent'], $flow, $stepIndex, $catalogueIndex);
    $kind = null;
    foreach (['capability', 'composition', 'intent'] as $candidate) {
        if (array_key_exists($candidate, $step)) {
            demand($kind === null, 'multiple-target-kinds');
            $kind = $candidate;
        }
    }
    demand($kind !== null, 'missing-target-kind');
    $id = identifier($step['id']);
    return [
        'id' => $id, 'kind' => $kind, 'target' => identifier($step[$kind]),
        'inputs' => $readLinks($step['inputs'], $flow, 'inputs', $id, $catalogueIndex),
        'parameters' => $readLinks($step['parameters'], $flow, 'parameters', $id, $catalogueIndex),
    ];
}

function simpleSource(array $ref): array
{
    demand(count($ref) === 1, 'single-source-required');
    $scope = array_key_first($ref);
    demand(in_array($scope, ['input', 'parameter'], true), 'unknown-simple-source');
    $name = identifier($ref[$scope]);
    return [$scope, $name];
}

function outputSource(array $ref): array
{
    $fields = mapFields($ref, ['step', 'output']);
    $port = identifier($fields['output']);
    return ['output', identifier($fields['step']), $port];
}

function checkBindingList(
    mixed $entries, ?string $flow, ?string $field, ?string $step, ?int $catalogueIndex = null,
): void {
    if (!is_array($entries) || !array_is_list($entries)) {
        if ($flow === null) {
            throw new Rejected('binding-list-required');
        }
        $owner = $step === null ? "composition '$flow'" : "composition '$flow', step '$step'";
        $location = catalogueEntrySuffix($catalogueIndex);
        throw new Rejected('binding-list-required', "Expected a binding list in $owner, field '$field'$location.");
    }
}

function keyedLinks(
    mixed $entries, callable $readSource, ?string $flow = null, ?string $field = null, ?string $step = null,
    ?int $catalogueIndex = null,
): array {
    checkBindingList($entries, $flow, $field, $step, $catalogueIndex);
    return array_map(static function ($entry) use ($readSource): array {
        demand(is_array($entry) && count($entry) === 1, 'one-port-required');
        $port = identifier(array_key_first($entry));
        return ['port' => $port, 'source' => $readSource($entry[$port])];
    }, $entries);
}

function projectionOrigin(array $ref): array
{
    if (array_key_exists('step', $ref) || array_key_exists('output', $ref)) {
        return outputSource($ref);
    }
    return simpleSource($ref);
}

function groupedProjection(array $ref): array
{
    mapFields($ref, ['from', 'field']);
    $field = identifier($ref['field']);
    demand(is_array($ref['from']), 'projection-shape');
    return ['field', projectionOrigin($ref['from']), $field];
}
