<?php

namespace Klsoft\Yii3KeycloakAuthz;

use Yiisoft\Http\Status;

final class PermissionTicketResult
{
    public function __construct(
        public readonly ?PermissionTicketResponse $permissionTicketResponse,
        public readonly int                       $responseStatusCode = Status::OK,
        public readonly array                     $errors = [])
    {
    }
}
