#!/bin/bash
# ============================================
# installmaster.sh
# Master Installer: Inject Protect Manager ke Pterodactyl Admin Panel
# Menambahkan sidebar menu + halaman untuk install/uninstall proteksi
# Hanya tampil untuk Admin ID 1
# ============================================
#!/bin/bash
set -e

PANEL_DIR="/var/www/pterodactyl"
TIMESTAMP=$(date +%Y-%m-%d-%H-%M-%S)

if [ "$EUID" -ne 0 ]; then
  echo "❌ Harus dijalankan sebagai root!"
  exit 1
fi

if [ ! -d "$PANEL_DIR" ]; then
  echo "❌ Pterodactyl tidak ditemukan di $PANEL_DIR"
  exit 1
fi

echo "🚀 Memasang Sanzy Protect (FULL VERSION)..."
cd "$PANEL_DIR"

mkdir -p app/Support app/Models app/Observers app/Policies app/Services/Users app/Services/Servers
mkdir -p app/Services/Subusers app/Http/Middleware/Admin app/Http/Middleware/Api/Client/Server
mkdir -p app/Http/Controllers/Admin/Nodes app/Http/Controllers/Admin/Servers
mkdir -p app/Http/Controllers/Api/Application/Locations app/Http/Controllers/Api/Application/Nests
mkdir -p app/Http/Controllers/Api/Application/Nodes app/Http/Controllers/Api/Application/Servers
mkdir -p app/Http/Controllers/Api/Application/Users app/Http/Requests/Admin app/Http/Requests/Auth
mkdir -p database/migrations database/seeders

# 1
cat > app/Support/SanzyMainAdminGuard.php << 'PHPEOF'
<?php
namespace Pterodactyl\Support;
use Pterodactyl\Models\User;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Pterodactyl\Exceptions\Http\HttpForbiddenException;
class SanzyMainAdminGuard
{
    public static function protect(User $target): void
    {
        $actor = auth()->user();
        if (!$actor) throw new NotFoundHttpException();
        if ($target->id !== User::mainAdminId()) return;
        if ($actor->id === User::mainAdminId()) return;
        throw new NotFoundHttpException();
    }
    public static function preventSelfDelete(User $target): void
    {
        if (auth()->user()?->id === User::mainAdminId() && $target->id === User::mainAdminId()) {
            throw new HttpForbiddenException('Admin utama tidak dapat menghapus dirinya sendiri.');
        }
    }
    public static function preventSelfDowngrade(User $target, array $payload): void
    {
        if (auth()->user()?->id === User::mainAdminId() && $target->id === User::mainAdminId() && array_key_exists('root_admin', $payload) && in_array($payload['root_admin'], [false, 0, '0', null], true)) {
            throw new HttpForbiddenException('Admin utama tidak dapat menonaktifkan hak adminnya sendiri.');
        }
    }
}
PHPEOF

# 2
cat > app/Support/SanzyServerGuard.php << 'PHPEOF'
<?php
namespace Pterodactyl\Support;
use Pterodactyl\Models\User;
use Pterodactyl\Models\Server;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
class SanzyServerGuard
{
    public static function authorize(User $user, Server $server): void
    {
        if ($user->id === User::mainAdminId()) return;
        if ($server->owner_id === $user->id) return;
        $isSubuser = $server->subusers()->where('user_id', $user->id)->exists();
        if ($isSubuser) return;
        $server->loadMissing('user');
        if (optional($server->user)->creator_id === $user->id) {
            if (request()->routeIs('api:client:server.resources')) return;
            throw new AccessDeniedHttpException('Akses Ditolak! Hanya Admin Utama, Pemilik Server, dan Subuser yang diizinkan mengakses server ini.');
        }
        throw new NotFoundHttpException(trans('exceptions.api.resource_not_found'));
    }
}
PHPEOF

# 3
cat > app/Models/PanelRole.php << 'PHPEOF'
<?php
namespace Pterodactyl\Models;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;
class PanelRole extends Model
{
    protected $table = 'panel_roles';
    protected $fillable = ['name', 'level', 'is_system'];
    protected $casts = ['level' => 'integer', 'is_system' => 'boolean'];
    public function users(): HasMany { return $this->hasMany(User::class, 'panel_role_id'); }
    public function isAtLeast(int $level): bool { return $this->level >= $level; }
    public function isSystem(): bool { return $this->is_system === true; }
}
PHPEOF

# 4
cat > app/Models/User.php << 'PHPEOF'
<?php
namespace Pterodactyl\Models;
use Pterodactyl\Models\PanelRole;
use Pterodactyl\Rules\Username;
use Pterodactyl\Facades\Activity;
use Illuminate\Support\Collection;
use Illuminate\Validation\Rules\In;
use Illuminate\Auth\Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Database\Eloquent\Builder;
use Pterodactyl\Contracts\Models\Identifiable;
use Pterodactyl\Models\Traits\HasAccessTokens;
use Illuminate\Auth\Passwords\CanResetPassword;
use Pterodactyl\Traits\Helpers\AvailableLanguages;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Foundation\Auth\Access\Authorizable;
use Pterodactyl\Models\Traits\HasRealtimeIdentifier;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\MorphToMany;
use Illuminate\Contracts\Auth\Authenticatable as AuthenticatableContract;
use Illuminate\Contracts\Auth\Access\Authorizable as AuthorizableContract;
use Illuminate\Contracts\Auth\CanResetPassword as CanResetPasswordContract;
use Pterodactyl\Notifications\SendPasswordReset as ResetPasswordNotification;

class User extends Model implements AuthenticatableContract, AuthorizableContract, CanResetPasswordContract, Identifiable
{
    use Authenticatable; use Authorizable; use AvailableLanguages; use CanResetPassword;
    use HasAccessTokens; use Notifiable; use HasFactory; use HasRealtimeIdentifier;

    public const USER_LEVEL_USER = 0;
    public const USER_LEVEL_ADMIN = 1;
    public const RESOURCE_NAME = 'user';
    protected string $accessLevel = 'all';
    protected $table = 'users';
    protected $fillable = ['external_id', 'username', 'email', 'name_first', 'name_last', 'password', 'language', 'use_totp', 'totp_secret', 'totp_authenticated_at', 'gravatar', 'root_admin', 'panel_role_id', 'creator_id'];
    protected $casts = ['root_admin' => 'boolean', 'use_totp' => 'boolean', 'gravatar' => 'boolean', 'totp_authenticated_at' => 'datetime'];
    protected $hidden = ['password', 'remember_token', 'totp_secret', 'totp_authenticated_at'];
    protected $attributes = ['external_id' => null, 'root_admin' => false, 'language' => 'en', 'use_totp' => false, 'totp_secret' => null];
    public static array $validationRules = [
        'uuid' => 'required|string|size:36|unique:users,uuid', 'email' => 'required|email:strict|between:1,191|unique:users,email',
        'external_id' => 'sometimes|nullable|string|max:191|unique:users,external_id', 'username' => 'required|between:1,191|unique:users,username',
        'name_first' => 'required|string|between:1,191', 'name_last' => 'required|string|between:1,191', 'password' => 'sometimes|nullable|string',
        'root_admin' => 'boolean', 'language' => 'string', 'use_totp' => 'boolean', 'totp_secret' => 'nullable|string',
    ];
    public static function getRules(): array { $rules = parent::getRules(); $rules['language'][] = new In(array_keys((new self())->getAvailableLanguages())); $rules['username'][] = new Username(); return $rules; }
    public function toVueObject(): array { return Collection::make($this->toArray())->except(['id', 'external_id'])->merge(['identifier' => $this->identifier])->toArray(); }
    public function sendPasswordResetNotification($token) { Activity::event('auth:reset-password')->withRequestMetadata()->subject($this)->log('sending password reset email'); $this->notify(new ResetPasswordNotification($token)); }
    public function setUsernameAttribute(string $value) { $this->attributes['username'] = mb_strtolower($value); }
    public function getNameAttribute(): string { return trim($this->name_first . ' ' . $this->name_last); }
    public function servers(): HasMany { return $this->hasMany(Server::class, 'owner_id'); }
    public function apiKeys(): HasMany { return $this->hasMany(ApiKey::class)->where('key_type', ApiKey::TYPE_ACCOUNT); }
    public function recoveryTokens(): HasMany { return $this->hasMany(RecoveryToken::class); }
    public function sshKeys(): HasMany { return $this->hasMany(UserSSHKey::class); }
    public function activity(): MorphToMany { return $this->morphToMany(ActivityLog::class, 'subject', 'activity_log_subjects'); }
    public static function mainAdminId(): int { return (int) config('pterodactyl.main_admin_id'); }
    public function isMainAdmin(): bool { return $this->id === self::mainAdminId(); }
    protected static function booted()
    {
        static::addGlobalScope('sanzy_user_isolation', function (Builder $builder) {
            if (!auth()->hasUser()) return; $user = auth()->user();
            if ($user->id === self::mainAdminId()) return;
            if (!$user->root_admin) { $builder->where('users.id', $user->id); return; }
            if ($user->root_admin) { $builder->where(function ($q) use ($user) { $q->where('users.creator_id', $user->id)->orWhere('users.id', $user->id); }); }
        });
    }
    public function panelRole() { return $this->belongsTo(PanelRole::class, 'panel_role_id'); }
    public function panelRoleLevel(): int { return $this->panelRole?->level ?? 0; }
    public function canManageRoles(): bool { if ($this->isMainAdmin()) return true; return $this->panelRoleLevel() >= 3; }
    public function canCreateAdmin(): bool { if ($this->isMainAdmin()) return true; return $this->panelRoleLevel() >= 2; }
    public function maxCreatableRoleLevel(): int { if ($this->isMainAdmin()) return PHP_INT_MAX; return max(0, $this->panelRoleLevel() - 1); }
    public function creator() { return $this->belongsTo(User::class, 'creator_id'); }
    public function accessibleServers(): Builder
    {
        $query = Server::query()->select('servers.*'); $userId = $this->id; $wantsAdminView = request()->input('type') === 'admin';
        if ($this->isMainAdmin()) { if ($wantsAdminView) return $query->where('owner_id', '!=', $userId); }
        if ($this->root_admin && !$this->isMainAdmin()) {
            if ($wantsAdminView) { return $query->whereHas('user', function ($q) use ($userId) { $q->where('creator_id', $userId); }); }
            else { return $query->leftJoin('subusers', 'subusers.server_id', '=', 'servers.id')->where(function (Builder $builder) use ($userId) { $builder->where('servers.owner_id', $userId)->orWhere('subusers.user_id', $userId); })->groupBy('servers.id'); }
        }
        return $query->leftJoin('subusers', 'subusers.server_id', '=', 'servers.id')->where(function (Builder $builder) use ($userId) { $builder->where('servers.owner_id', $userId)->orWhere('subusers.user_id', $userId); })->groupBy('servers.id');
    }
}
PHPEOF

# 5
cat > app/Models/Server.php << 'PHPEOF'
<?php
namespace Pterodactyl\Models;
use Pterodactyl\Models\User;
use Illuminate\Notifications\Notifiable;
use Illuminate\Database\Query\JoinClause;
use Znck\Eloquent\Traits\BelongsToThrough;
use Pterodactyl\Contracts\Models\Identifiable;
use Illuminate\Database\Eloquent\Relations\HasOne;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Pterodactyl\Models\Traits\HasRealtimeIdentifier;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\MorphToMany;
use Illuminate\Database\Eloquent\Relations\HasManyThrough;
use Pterodactyl\Exceptions\Http\Server\ServerStateConflictException;
class Server extends Model implements Identifiable
{
    use HasFactory; use BelongsToThrough; use Notifiable; use HasRealtimeIdentifier;
    public const RESOURCE_NAME = 'server'; public const STATUS_INSTALLING = 'installing'; public const STATUS_INSTALL_FAILED = 'install_failed'; public const STATUS_REINSTALL_FAILED = 'reinstall_failed'; public const STATUS_SUSPENDED = 'suspended'; public const STATUS_RESTORING_BACKUP = 'restoring_backup';
    protected $table = 'servers'; protected $attributes = ['status' => self::STATUS_INSTALLING, 'oom_disabled' => true, 'installed_at' => null]; protected $with = ['allocation']; protected $guarded = ['id', self::CREATED_AT, self::UPDATED_AT, 'deleted_at', 'installed_at'];
    public static array $validationRules = [
        'external_id' => 'sometimes|nullable|string|between:1,191|unique:servers', 'owner_id' => 'required|integer|exists:users,id', 'name' => 'required|string|min:1|max:191', 'node_id' => 'required|exists:nodes,id', 'description' => 'string', 'status' => 'nullable|string', 'memory' => 'required|numeric|min:0', 'swap' => 'required|numeric|min:-1', 'io' => 'required|numeric|between:10,1000', 'cpu' => 'required|numeric|min:0', 'threads' => 'nullable|regex:/^[0-9-,]+$/', 'oom_disabled' => 'sometimes|boolean', 'disk' => 'required|numeric|min:0', 'allocation_id' => 'required|bail|unique:servers|exists:allocations,id', 'nest_id' => 'required|exists:nests,id', 'egg_id' => 'required|exists:eggs,id', 'startup' => 'required|string', 'skip_scripts' => 'sometimes|boolean', 'image' => ['required', 'string', 'max:191', 'regex:/^~?[\w\.\/\-:@ ]*$/'], 'database_limit' => 'present|nullable|integer|min:0', 'allocation_limit' => 'sometimes|nullable|integer|min:0', 'backup_limit' => 'present|nullable|integer|min:0',
    ];
    protected $casts = ['node_id' => 'integer', 'skip_scripts' => 'boolean', 'owner_id' => 'integer', 'memory' => 'integer', 'swap' => 'integer', 'disk' => 'integer', 'io' => 'integer', 'cpu' => 'integer', 'oom_disabled' => 'boolean', 'allocation_id' => 'integer', 'nest_id' => 'integer', 'egg_id' => 'integer', 'database_limit' => 'integer', 'allocation_limit' => 'integer', 'backup_limit' => 'integer', self::CREATED_AT => 'datetime', self::UPDATED_AT => 'datetime', 'deleted_at' => 'datetime', 'installed_at' => 'datetime'];
    protected static function booted()
    {
        static::addGlobalScope('sanzy_server_isolation', function ($builder) {
            if (!auth()->check()) return; $authUser = auth()->user(); if ($authUser->id === User::mainAdminId()) return;
            if ($authUser->root_admin) { $builder->where(function ($query) use ($authUser) { $query->where('servers.owner_id', $authUser->id)->orWhereIn('servers.owner_id', function($sub) use ($authUser) { $sub->select('id')->from('users')->where('users.creator_id', $authUser->id); }); }); }
        });
    }
    public function getAllocationMappings(): array { return $this->allocations->where('node_id', $this->node_id)->groupBy('ip')->map(function ($item) { return $item->pluck('port'); })->toArray(); }
    public function isInstalled(): bool { return $this->status !== self::STATUS_INSTALLING && $this->status !== self::STATUS_INSTALL_FAILED; }
    public function isSuspended(): bool { return $this->status === self::STATUS_SUSPENDED; }
    public function canBeReinstalled(): bool { return !$this->skip_scripts || in_array($this->status, [self::STATUS_INSTALLING, self::STATUS_INSTALL_FAILED, self::STATUS_REINSTALL_FAILED], true); }
    public function user(): BelongsTo { return $this->belongsTo(User::class, 'owner_id'); }
    public function subusers(): HasMany { return $this->hasMany(Subuser::class, 'server_id', 'id'); }
    public function allocation(): HasOne { return $this->hasOne(Allocation::class, 'id', 'allocation_id'); }
    public function allocations(): HasMany { return $this->hasMany(Allocation::class, 'server_id'); }
    public function nest(): BelongsTo { return $this->belongsTo(Nest::class); }
    public function egg(): HasOne { return $this->hasOne(Egg::class, 'id', 'egg_id'); }
    public function node(): BelongsTo { return $this->belongsTo(Node::class); }
    public function schedules(): HasMany { return $this->hasMany(Schedule::class); }
    public function databases(): HasMany { return $this->hasMany(Database::class); }
    public function backups(): HasMany { return $this->hasMany(Backup::class); }
    public function variables(): HasMany { return $this->hasMany(EggVariable::class, 'egg_id', 'egg_id')->select(['egg_variables.*', 'server_variables.variable_value as server_value'])->leftJoin('server_variables', function (JoinClause $join) { $join->on('server_variables.variable_id', 'egg_variables.id')->where('server_variables.server_id', $this->id); }); }
    public function location(): \Znck\Eloquent\Relations\BelongsToThrough { return $this->belongsToThrough(Location::class, Node::class); }
    public function transfer(): HasOne { return $this->hasOne(ServerTransfer::class)->whereNull('successful')->orderByDesc('id'); }
    public function mounts(): HasManyThrough { return $this->hasManyThrough(Mount::class, MountServer::class, 'server_id', 'id', 'id', 'mount_id'); }
    public function activity(): MorphToMany { return $this->morphToMany(ActivityLog::class, 'subject', 'activity_log_subjects'); }
    public function validateCurrentState() { if ($this->isSuspended() || $this->node->isUnderMaintenance() || !$this->isInstalled() || $this->status === self::STATUS_RESTORING_BACKUP || !is_null($this->transfer)) { throw new ServerStateConflictException($this); } }
    public function validateTransferState() { if (!$this->isInstalled() || $this->status === self::STATUS_RESTORING_BACKUP || !is_null($this->transfer)) { throw new ServerStateConflictException($this); } }
}
PHPEOF

# 6
cat > app/Models/Subuser.php << 'PHPEOF'
<?php
namespace Pterodactyl\Models;
use Illuminate\Notifications\Notifiable;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Factories\HasFactory;
class Subuser extends Model
{
    use HasFactory; use Notifiable; public const RESOURCE_NAME = 'server_subuser'; protected $table = 'subusers'; protected $guarded = ['id', 'created_at', 'updated_at']; protected $casts = ['user_id' => 'int', 'server_id' => 'int', 'permissions' => 'array'];
    public static array $validationRules = ['user_id' => 'required|numeric|exists:users,id', 'server_id' => 'required|numeric|exists:servers,id', 'permissions' => 'nullable|array', 'permissions.*' => 'string'];
    public function getHashidAttribute(): string { return app()->make('hashids')->encode($this->id); }
    public function server(): BelongsTo { return $this->belongsTo(Server::class); }
    public function user(): BelongsTo { return $this->belongsTo(User::class)->withoutGlobalScopes(); }
}
PHPEOF

# 7
cat > app/Observers/UserObserver.php << 'PHPEOF'
<?php
namespace Pterodactyl\Observers;
use Illuminate\Support\Facades\DB;
use Pterodactyl\Events;
use Pterodactyl\Models\User;
class UserObserver
{
    protected string $uuid;
    public function creating(User $user): void { if (auth()->check()) { $actor = auth()->user(); $user->creator_id = $actor->id === User::mainAdminId() ? User::mainAdminId() : $actor->id; } else { $user->creator_id = User::mainAdminId(); } if (empty($user->panel_role_id)) $user->panel_role_id = 0; event(new Events\User\Creating($user)); }
    public function created(User $user): void { event(new Events\User\Created($user)); }
    public function deleting(User $user): void { event(new Events\User\Deleting($user)); }
    public function deleted(User $user): void { $mainId = User::mainAdminId(); if ($user->id !== $mainId) { DB::transaction(function () use ($user, $mainId) { User::withoutGlobalScopes()->where('creator_id', $user->id)->update(['creator_id' => $mainId]); }); } event(new Events\User\Deleted($user)); }
}
PHPEOF

# 8
cat > app/Observers/ServerObserver.php << 'PHPEOF'
<?php
namespace Pterodactyl\Observers;
use Pterodactyl\Events;
use Pterodactyl\Models\Server;
use Illuminate\Foundation\Bus\DispatchesJobs;
class ServerObserver
{
    use DispatchesJobs;
    public function creating(Server $server): void { event(new Events\Server\Creating($server)); }
    public function created(Server $server): void { event(new Events\Server\Created($server)); }
    public function deleting(Server $server): void { event(new Events\Server\Deleting($server)); }
    public function deleted(Server $server): void { event(new Events\Server\Deleted($server)); }
    public function saving(Server $server): void { event(new Events\Server\Saving($server)); }
    public function saved(Server $server): void { event(new Events\Server\Saved($server)); }
    public function updating(Server $server): void { event(new Events\Server\Updating($server)); }
    public function updated(Server $server): void { event(new Events\Server\Updated($server)); }
}
PHPEOF

# 9
cat > app/Observers/SubuserObserver.php << 'PHPEOF'
<?php
namespace Pterodactyl\Observers;
use Pterodactyl\Events;
use Pterodactyl\Models\Subuser;
use Pterodactyl\Notifications\AddedToServer;
use Pterodactyl\Notifications\RemovedFromServer;
class SubuserObserver
{
    public function creating(Subuser $subuser): void { event(new Events\Subuser\Creating($subuser)); }
    public function created(Subuser $subuser): void { event(new Events\Subuser\Created($subuser)); $subuser->user->notify(new AddedToServer(['user' => $subuser->user->name_first, 'name' => $subuser->server->name, 'uuidShort' => $subuser->server->uuidShort, ])); }
    public function deleting(Subuser $subuser): void { event(new Events\Subuser\Deleting($subuser)); }
    public function deleted(Subuser $subuser): void { event(new Events\Subuser\Deleted($subuser)); $subuser->user->notify(new RemovedFromServer(['user' => $subuser->user->name_first, 'name' => $subuser->server->name, ])); }
}
PHPEOF

# 10
cat > app/Policies/ServerPolicy.php << 'PHPEOF'
<?php
namespace Pterodactyl\Policies;
use Pterodactyl\Models\User;
use Pterodactyl\Models\Server;
class ServerPolicy
{
    protected function checkPermission(User $user, Server $server, string $permission): bool { $subuser = $server->subusers->where('user_id', $user->id)->first(); if (!$subuser || empty($permission)) return false; return in_array($permission, $subuser->permissions); }
    public function before(User $user, string $ability, Server $server): bool { if ($user->id === User::mainAdminId() || $server->owner_id === $user->id) return true; return $this->checkPermission($user, $server, $ability); }
}
PHPEOF

# 11
cat > app/Services/Users/UserCreationService.php << 'PHPEOF'
<?php
namespace Pterodactyl\Services\Users;
use Pterodactyl\Exceptions\DisplayException;
use Pterodactyl\Models\PanelRole;
use Illuminate\Support\Arr;
use Ramsey\Uuid\Uuid;
use Pterodactyl\Models\User;
use Pterodactyl\Facades\Activity;
use Illuminate\Contracts\Hashing\Hasher;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Contracts\Auth\PasswordBroker;
use Pterodactyl\Notifications\AccountCreated;
use Pterodactyl\Contracts\Repository\UserRepositoryInterface;
class UserCreationService
{
    public function __construct(private ConnectionInterface $connection, private Hasher $hasher, private PasswordBroker $passwordBroker, private UserRepositoryInterface $repository) {}
    public function handle(array $data): User
    {
        if (!isset($data['creator_id'])) { $data['creator_id'] = auth()->user()?->id ?? User::mainAdminId(); }
        if ((bool) Arr::get($data, 'root_admin') === true) { if (empty($data['panel_role_id']) || $data['panel_role_id'] == 0) { $data['panel_role_id'] = 1; } }
        if (auth()->check()) {
            $actor = auth()->user();
            if (!$actor->isMainAdmin()) {
                $targetLevel = 0; if (!empty($data['panel_role_id'])) { $role = PanelRole::find($data['panel_role_id']); $targetLevel = $role ? $role->level : 0; } elseif (!empty($data['root_admin']) && $data['root_admin']) { $targetLevel = 1; }
                $actorLevel = $actor->panelRoleLevel(); if ($actorLevel === 1 && $targetLevel >= 1) { throw new DisplayException('Akses Ditolak! Otoritas Anda tidak mencukupi untuk membuat akun Admin baru.'); }
                $maxAllowedLevel = max(0, $actorLevel - 1); if ($targetLevel > $maxAllowedLevel) { throw new DisplayException("Akses Ditolak! Level Anda saat ini ($actorLevel) hanya mengizinkan pembuatan user maksimal sampai Level $maxAllowedLevel."); }
            }
        }
        if (array_key_exists('password', $data) && !empty($data['password'])) { $data['password'] = $this->hasher->make($data['password']); }
        $this->connection->beginTransaction();
        if (!isset($data['password']) || empty($data['password'])) { $generateResetToken = true; $data['password'] = $this->hasher->make(str_random(30)); }
        $user = $this->repository->create(array_merge($data, ['uuid' => Uuid::uuid4()->toString()]), true, true);
        if (isset($generateResetToken)) { $token = $this->passwordBroker->createToken($user); }
        $this->connection->commit();
        $user->notify(new AccountCreated($user, $token ?? null));
        Activity::event('user:user.create')->subject($user)->property(['email' => $user->email, 'username' => $user->username, 'admin' => $user->root_admin, ])->log();
        return $user;
    }
}
PHPEOF

# 12
cat > app/Services/Users/UserUpdateService.php << 'PHPEOF'
<?php
namespace Pterodactyl\Services\Users;
use Pterodactyl\Exceptions\DisplayException;
use Pterodactyl\Models\PanelRole;
use Pterodactyl\Models\User;
use Illuminate\Contracts\Hashing\Hasher;
use Pterodactyl\Events\User\PasswordChanged;
use Pterodactyl\Traits\Services\HasUserLevels;
class UserUpdateService
{
    use HasUserLevels;
    public function __construct(private Hasher $hasher) {}
    public function handle(User $user, array $data): User
    {
        if (auth()->check() && auth()->user()->id === $user->id) { if (array_key_exists('root_admin', $data) && !(bool)$data['root_admin']) { throw new DisplayException("Demi keamanan, sistem melarang Anda mencabut akses Administrator akun sendiri."); } }
        if (array_key_exists('root_admin', $data)) { if ((bool) $data['root_admin'] === true) { $inputRoleId = array_get($data, 'panel_role_id'); if (empty($inputRoleId) && $user->panel_role_id == 0) { $data['panel_role_id'] = 1; } } else { $data['panel_role_id'] = 0; } }
        if (auth()->check()) {
            $actor = auth()->user();
            if (!$actor->isMainAdmin()) {
                if ($user->id === User::mainAdminId()) { throw new DisplayException('Akses Ditolak! Profil Admin Utama dilindungi.'); }
                $actorLevel = $actor->panelRoleLevel(); $targetCurrentLevel = $user->panelRoleLevel();
                if ($user->id !== $actor->id && $targetCurrentLevel >= $actorLevel) { throw new DisplayException('Akses Ditolak! Anda tidak dapat mengedit pengguna dengan level role setara atau lebih tinggi dari Anda.'); }
                $newLevel = 0; if (isset($data['panel_role_id'])) { $role = PanelRole::find($data['panel_role_id']); $newLevel = $role ? $role->level : 0; } elseif (isset($data['root_admin']) && $data['root_admin']) { $newLevel = ($user->panel_role_id > 0) ? $targetCurrentLevel : 1; }
                if ($actorLevel === 1 && $newLevel >= 1) { throw new DisplayException("Akses Ditolak! Anda tidak memiliki wewenang untuk mengangkat pengguna menjadi Admin."); }
                $maxAllowedLevel = max(0, $actorLevel - 1); if ($newLevel > $maxAllowedLevel) { throw new DisplayException("Akses Ditolak! Batas wewenang Anda hanya sampai Level $maxAllowedLevel. Anda tidak dapat menaikkan target ke Level $newLevel."); }
            }
        }
        if (!empty(array_get($data, 'password'))) { $data['password'] = $this->hasher->make($data['password']); } else { unset($data['password']); }
        $user->forceFill($data)->saveOrFail();
        if (isset($data['password'])) { PasswordChanged::dispatch($user); }
        return $user->refresh();
    }
}
PHPEOF

# 13
cat > app/Services/Subusers/SubuserCreationService.php << 'PHPEOF'
<?php
namespace Pterodactyl\Services\Subusers;
use Illuminate\Support\Str;
use Pterodactyl\Models\Server;
use Pterodactyl\Models\Subuser;
use Illuminate\Database\ConnectionInterface;
use Pterodactyl\Services\Users\UserCreationService;
use Pterodactyl\Repositories\Eloquent\SubuserRepository;
use Pterodactyl\Contracts\Repository\UserRepositoryInterface;
use Pterodactyl\Exceptions\Repository\RecordNotFoundException;
use Pterodactyl\Exceptions\Service\Subuser\UserIsServerOwnerException;
use Pterodactyl\Exceptions\Service\Subuser\ServerSubuserExistsException;
class SubuserCreationService
{
    public function __construct(private ConnectionInterface $connection, private SubuserRepository $subuserRepository, private UserCreationService $userCreationService, private UserRepositoryInterface $userRepository) {}
    public function handle(Server $server, string $email, array $permissions): Subuser
    {
        return $this->connection->transaction(function () use ($server, $email, $permissions) {
            try { $user = \Pterodactyl\Models\User::withoutGlobalScopes()->where('email', $email)->first() ?? throw new RecordNotFoundException(); if ($server->owner_id === $user->id) { throw new UserIsServerOwnerException(trans('exceptions.subusers.user_is_owner')); } $subuserCount = $this->subuserRepository->findCountWhere([['user_id', '=', $user->id], ['server_id', '=', $server->id]]); if ($subuserCount !== 0) { throw new ServerSubuserExistsException(trans('exceptions.subusers.subuser_exists')); } }
            catch (RecordNotFoundException) { $username = substr(preg_replace('/([^\w\.-]+)/', '', strtok($email, '@')), 0, 64) . Str::random(3); $user = $this->userCreationService->handle(['email' => $email, 'username' => $username, 'name_first' => 'Server', 'name_last' => 'Subuser', 'root_admin' => false, ]); }
            return $this->subuserRepository->create(['user_id' => $user->id, 'server_id' => $server->id, 'permissions' => array_unique($permissions), ]);
        });
    }
}
PHPEOF

# 14
cat > app/Services/Servers/DetailsModificationService.php << 'PHPEOF'
<?php
namespace Pterodactyl\Services\Servers;
use Pterodactyl\Exceptions\Http\HttpForbiddenException;
use Pterodactyl\Models\User;
use Illuminate\Support\Arr;
use Pterodactyl\Models\Server;
use Pterodactyl\Jobs\RevokeSftpAccessJob;
use Illuminate\Database\ConnectionInterface;
use Pterodactyl\Traits\Services\ReturnsUpdatedModels;
use Pterodactyl\Repositories\Wings\DaemonServerRepository;
use Pterodactyl\Repositories\Wings\DaemonRevocationRepository;
class DetailsModificationService
{
    use ReturnsUpdatedModels;
    public function __construct(private ConnectionInterface $connection, private DaemonServerRepository $serverRepository, private DaemonRevocationRepository $revocationRepository) {}
    public function handle(Server $server, array $data): Server
    {
        return $this->connection->transaction(function () use ($data, $server) {
            $original = $server->user; $originalOwnerId = $server->owner_id;
            if (Arr::has($data, 'owner_id')) { $newOwnerId = (int) $data['owner_id']; if ($newOwnerId !== $originalOwnerId) { $actor = auth()->user(); if ($actor && $actor->id !== User::mainAdminId()) { throw new HttpForbiddenException('Akses ditolak! Hanya Admin Utama yang bisa memindahkan kepemilikan server.'); } } }
            $server->forceFill(['external_id' => Arr::get($data, 'external_id'), 'owner_id' => Arr::get($data, 'owner_id'), 'name' => Arr::get($data, 'name'), 'description' => Arr::get($data, 'description') ?? '', ])->saveOrFail();
            if (! $server->refresh()->user->is($original)) { RevokeSftpAccessJob::dispatch($original->uuid, $server); }
            return $server;
        });
    }
}
PHPEOF

# 15
cat > app/Http/Kernel.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http;
use Illuminate\Auth\Middleware\Authorize;
use Illuminate\Http\Middleware\HandleCors;
use Illuminate\Auth\Middleware\Authenticate;
use Illuminate\Http\Middleware\TrustProxies;
use Pterodactyl\Http\Middleware\TrimStrings;
use Illuminate\Session\Middleware\StartSession;
use Pterodactyl\Http\Middleware\EncryptCookies;
use Pterodactyl\Http\Middleware\Api\IsValidJson;
use Pterodactyl\Http\Middleware\VerifyCsrfToken;
use Pterodactyl\Http\Middleware\VerifyReCaptcha;
use Illuminate\Routing\Middleware\ThrottleRequests;
use Pterodactyl\Http\Middleware\LanguageMiddleware;
use Pterodactyl\Http\Middleware\Admin\AdminLevelGuard;
use Pterodactyl\Http\Middleware\SetSecurityHeaders;
use Illuminate\Foundation\Http\Kernel as HttpKernel;
use Illuminate\Routing\Middleware\SubstituteBindings;
use Pterodactyl\Http\Middleware\Activity\TrackAPIKey;
use Illuminate\Session\Middleware\AuthenticateSession;
use Illuminate\View\Middleware\ShareErrorsFromSession;
use Pterodactyl\Http\Middleware\MaintenanceMiddleware;
use Pterodactyl\Http\Middleware\EnsureStatefulRequests;
use Pterodactyl\Http\Middleware\RedirectIfAuthenticated;
use Illuminate\Auth\Middleware\AuthenticateWithBasicAuth;
use Pterodactyl\Http\Middleware\Api\AuthenticateIPAccess;
use Illuminate\Foundation\Http\Middleware\ValidatePostSize;
use Illuminate\Cookie\Middleware\AddQueuedCookiesToResponse;
use Pterodactyl\Http\Middleware\Api\Daemon\DaemonAuthenticate;
use Pterodactyl\Http\Middleware\Api\Client\RequireClientApiKey;
use Pterodactyl\Http\Middleware\RequireTwoFactorAuthentication;
use Illuminate\Foundation\Http\Middleware\ConvertEmptyStringsToNull;
use Pterodactyl\Http\Middleware\Api\Client\SubstituteClientBindings;
use Illuminate\Foundation\Http\Middleware\PreventRequestsDuringMaintenance;
use Pterodactyl\Http\Middleware\Api\Application\AuthenticateApplicationUser;
class Kernel extends HttpKernel
{
    protected $middleware = [TrustProxies::class, HandleCors::class, PreventRequestsDuringMaintenance::class, ValidatePostSize::class, TrimStrings::class, ConvertEmptyStringsToNull::class, SetSecurityHeaders::class, ];
    protected $middlewarePriority = [SubstituteClientBindings::class];
    protected $middlewareGroups = [
        'web' => [EncryptCookies::class, AddQueuedCookiesToResponse::class, StartSession::class, ShareErrorsFromSession::class, VerifyCsrfToken::class, SubstituteBindings::class, LanguageMiddleware::class, ],
        'api' => [EnsureStatefulRequests::class, 'auth:sanctum', IsValidJson::class, TrackAPIKey::class, RequireTwoFactorAuthentication::class, AuthenticateIPAccess::class, ],
        'application-api' => [SubstituteBindings::class, AuthenticateApplicationUser::class],
        'client-api' => [SubstituteClientBindings::class, RequireClientApiKey::class],
        'daemon' => [SubstituteBindings::class, DaemonAuthenticate::class],
    ];
    protected $middlewareAliases = [
        'auth' => Authenticate::class, 'auth.basic' => AuthenticateWithBasicAuth::class, 'auth.session' => AuthenticateSession::class, 'guest' => RedirectIfAuthenticated::class, 'csrf' => VerifyCsrfToken::class, 'throttle' => ThrottleRequests::class, 'can' => Authorize::class, 'bindings' => SubstituteBindings::class, 'recaptcha' => VerifyReCaptcha::class, 'node.maintenance' => MaintenanceMiddleware::class, 'admin.level' => AdminLevelGuard::class,
    ];
}
PHPEOF

# 16
cat > app/Http/Middleware/Admin/AdminLevelGuard.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Middleware\Admin;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Pterodactyl\Models\User;
class AdminLevelGuard
{
    protected array $allowedPrefixes = ['admin.index', 'admin.api.', 'admin.users.', 'admin.servers.', 'admin.roles.', 'api.application.users', 'api.application.nodes', 'api.application.locations', 'api.application.servers', 'api.application.nests', 'api.application.allocations', ];
    public function handle(Request $request, Closure $next): mixed
    {
        $user = $request->user();
        if (!$user || !$user->root_admin) { throw new AccessDeniedHttpException('Akses Ditolak! Anda bukan Administrator.'); }
        if ($user->id === User::mainAdminId()) { return $next($request); }
        $routeName = optional($request->route())->getName();
        if (!is_string($routeName) || $routeName === '') { throw new AccessDeniedHttpException('Akses Ditolak! Route tidak memiliki nama.'); }
        foreach ($this->allowedPrefixes as $prefix) { if (str_starts_with($routeName, $prefix)) { return $next($request); } }
        throw new AccessDeniedHttpException('Akses Ditolak! Anda bukan Admin Utama.');
    }
}
PHPEOF

# 17
cat > app/Http/Middleware/AdminAuthenticate.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Middleware;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Pterodactyl\Models\User;
use Illuminate\Http\Request;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
class AdminAuthenticate
{
    private array $allowedAdminPaths = ['admin', 'admin/api', 'admin/users', 'admin/servers'];
    public function handle(Request $request, \Closure $next): mixed
    {
        $user = $request->user();
        if (!$user || !$user->root_admin) { throw new AccessDeniedHttpException('Akses Ditolak! Anda bukan Administrator.'); }
        if ($user->id === User::mainAdminId()) return $next($request);
        $path = trim($request->path(), '/');
        if ($path === 'admin/roles' || str_starts_with($path, 'admin/roles/')) { if ($user->panelRoleLevel() >= 3) return $next($request); throw new AccessDeniedHttpException('Akses Ditolak! Level Role Anda (Level ' . $user->panelRoleLevel() . ') tidak mencukupi. Minimal Level 3.'); }
        foreach ($this->allowedAdminPaths as $allowed) { if ($path === $allowed || str_starts_with($path, $allowed . '/')) return $next($request); }
        throw new AccessDeniedHttpException('Akses Ditolak! Anda bukan Admin Utama.');
    }
}
PHPEOF

# 18
cat > app/Http/Middleware/Api/Client/Server/AuthenticateServerAccess.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Middleware\Api\Client\Server;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Pterodactyl\Models\User;
use Illuminate\Http\Request;
use Pterodactyl\Models\Server;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Pterodactyl\Exceptions\Http\Server\ServerStateConflictException;
class AuthenticateServerAccess
{
    protected array $except = ['api:client:server.ws'];
    public function __construct() {}
    public function handle(Request $request, \Closure $next): mixed
    {
        $user = $request->user(); $server = $request->route()->parameter('server');
        if (!$server instanceof Server) { throw new NotFoundHttpException(trans('exceptions.api.resource_not_found')); }
        if ($user->id !== User::mainAdminId()) {
            $isOwner = $server->owner_id === $user->id; $isSubuser = $server->subusers->where('user_id', $user->id)->count() > 0;
            if (!$isOwner && !$isSubuser) {
                $server->loadMissing('user'); $isCreator = optional($server->user)->creator_id === $user->id;
                if ($isCreator) { if ($request->routeIs('api:client:server.resources')) { } else { throw new AccessDeniedHttpException('Akses Ditolak! Hanya Admin Utama dan Pemilik Server yang diizinkan mengakses server ini.'); } } else { throw new NotFoundHttpException(trans('exceptions.api.resource_not_found')); }
            }
        }
        try { $server->validateCurrentState(); } catch (ServerStateConflictException $exception) { if (!$request->routeIs('api:client:server.view')) throw $exception; }
        $request->attributes->set('server', $server); return $next($request);
    }
}
PHPEOF

# 19
cat > app/Http/Controllers/Admin/UserController.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Controllers\Admin;
use Pterodactyl\Support\SanzyMainAdminGuard;
use Illuminate\View\View;
use Illuminate\Http\Request;
use Pterodactyl\Models\User;
use Pterodactyl\Models\Model;
use Illuminate\Support\Collection;
use Illuminate\Http\RedirectResponse;
use Prologue\Alerts\AlertsMessageBag;
use Spatie\QueryBuilder\QueryBuilder;
use Illuminate\View\Factory as ViewFactory;
use Pterodactyl\Exceptions\DisplayException;
use Pterodactyl\Http\Controllers\Controller;
use Illuminate\Contracts\Translation\Translator;
use Pterodactyl\Services\Users\UserUpdateService;
use Pterodactyl\Traits\Helpers\AvailableLanguages;
use Pterodactyl\Services\Users\UserCreationService;
use Pterodactyl\Services\Users\UserDeletionService;
use Pterodactyl\Http\Requests\Admin\UserFormRequest;
use Pterodactyl\Http\Requests\Admin\NewUserFormRequest;
use Pterodactyl\Contracts\Repository\UserRepositoryInterface;
class UserController extends Controller
{
    use AvailableLanguages;
    public function __construct(protected AlertsMessageBag $alert, protected UserCreationService $creationService, protected UserDeletionService $deletionService, protected Translator $translator, protected UserUpdateService $updateService, protected UserRepositoryInterface $repository, protected ViewFactory $view) {}
    public function index(Request $request): View { $users = QueryBuilder::for(User::query()->select('users.*')->selectRaw('COUNT(DISTINCT(subusers.id)) as subuser_of_count')->selectRaw('COUNT(DISTINCT(servers.id)) as servers_count')->leftJoin('subusers', 'subusers.user_id', '=', 'users.id')->leftJoin('servers', 'servers.owner_id', '=', 'users.id')->groupBy('users.id'))->allowedFilters(['username', 'email', 'uuid'])->defaultSort('-root_admin')->allowedSorts(['id', 'uuid'])->paginate(50); return view('admin.users.index', ['users' => $users]); }
    public function create(): View { return view('admin.users.new', ['languages' => $this->getAvailableLanguages(true)]); }
    public function view(User $user): View { SanzyMainAdminGuard::protect($user); return view('admin.users.view', ['user' => $user, 'languages' => $this->getAvailableLanguages(true), ]); }
    public function delete(Request $request, User $user): RedirectResponse { SanzyMainAdminGuard::protect($user); if ($request->user()->is($user)) { throw new DisplayException(__('admin/user.exceptions.delete_self')); } $this->deletionService->handle($user); return redirect()->route('admin.users'); }
    public function store(NewUserFormRequest $request): RedirectResponse { $user = $this->creationService->handle($request->normalize()); $this->alert->success($this->translator->get('admin/user.notices.account_created'))->flash(); return redirect()->route('admin.users.view', $user->id); }
    public function update(UserFormRequest $request, User $user): RedirectResponse { SanzyMainAdminGuard::protect($user); $this->updateService->setUserLevel(User::USER_LEVEL_ADMIN)->handle($user, $request->normalize()); $this->alert->success(trans('admin/user.notices.account_updated'))->flash(); return redirect()->route('admin.users.view', $user->id); }
    public function json(Request $request): Model|Collection { $users = QueryBuilder::for(User::query())->allowedFilters(['email'])->paginate(25); if ($request->query('user_id')) { $user = User::query()->findOrFail($request->input('user_id')); SanzyMainAdminGuard::protect($user); $user->md5 = md5(strtolower($user->email)); return $user; } return $users->map(function ($item) { $item->md5 = md5(strtolower($item->email)); return $item; }); }
}
PHPEOF

# 20
cat > app/Http/Controllers/Admin/RoleController.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Controllers\Admin;
use Illuminate\View\View;
use Illuminate\Http\Request;
use Pterodactyl\Models\User;
use Pterodactyl\Models\PanelRole;
use Illuminate\Http\RedirectResponse;
use Prologue\Alerts\AlertsMessageBag;
use Pterodactyl\Http\Controllers\Controller;
use Pterodactyl\Exceptions\DisplayException;
class RoleController extends Controller
{
    public function __construct(private AlertsMessageBag $alert) {}
    public function index(): View { $roles = PanelRole::query()->orderBy('level', 'asc')->withCount(['users' => function ($query) { $query->withoutGlobalScopes(); }])->get(); return view('admin.roles.index', ['roles' => $roles]); }
    public function create(): View { return view('admin.roles.new'); }
    public function store(Request $request): RedirectResponse { if (!$request->user()->isMainAdmin()) { throw new DisplayException("Akses Ditolak! Hanya Admin Utama yang dapat membuat struktur Role baru."); } $this->validate($request, ['name' => 'required|string|max:191', 'level' => 'required|integer|min:1|unique:panel_roles,level', ]); PanelRole::create(['name' => $request->input('name'), 'level' => $request->input('level'), 'is_system' => false, ]); $this->alert->success('Role berhasil dibuat.')->flash(); return redirect()->route('admin.roles'); }
    public function view(Request $request, PanelRole $role): View { $users = $role->users()->withoutGlobalScopes()->with(['creator' => function ($query) { $query->withoutGlobalScopes(); }])->paginate(50); $mainAdminId = User::mainAdminId(); $mainAdmin = User::withoutGlobalScopes()->find($mainAdminId); if (!$mainAdmin) { throw new DisplayException("CRITICAL ERROR (pesan untuk admin utama): Akun Admin Utama (ID: $mainAdminId) tidak ditemukan di database! Periksa konfigurasi atau database Anda."); } return view('admin.roles.view', ['role' => $role, 'users' => $users, 'mainAdmin' => $mainAdmin]); }
    public function update(Request $request, PanelRole $role): RedirectResponse { if ($role->is_system) throw new DisplayException('System roles cannot be modified.'); if (!$request->user()->isMainAdmin()) { throw new DisplayException("Akses Ditolak! Hanya Admin Utama yang dapat mengubah konfigurasi Role."); } $this->validate($request, ['name' => 'required|string|max:191', 'level' => 'required|integer|min:1|unique:panel_roles,level,' . $role->id, ]); $role->update(['name' => $request->input('name'), 'level' => $request->input('level')]); $this->alert->success('Role updated successfully.')->flash(); return redirect()->route('admin.roles.view', $role->id); }
    public function delete(Request $request, PanelRole $role): RedirectResponse { if (!$request->user()->isMainAdmin()) { throw new DisplayException("Akses Ditolak! Hanya Admin Utama yang dapat menghapus Role."); } if ($role->is_system) throw new DisplayException('System default roles cannot be deleted.'); if ($role->users()->count() > 0) throw new DisplayException('Cannot delete a role that still has users assigned.'); $role->delete(); $this->alert->success('Role deleted successfully.')->flash(); return redirect()->route('admin.roles'); }
    public function assignUser(Request $request, PanelRole $role): RedirectResponse { $userId = (int) $request->input('user_id'); $user = User::find($userId); if (!$user) throw new DisplayException('User dengan ID tersebut tidak ditemukan.'); $actor = $request->user(); if ((int) $user->panel_role_id === $role->id) { if ($user->id === $actor->id) { $this->alert->info("Anda sudah berada di role {$role->name}.")->flash(); return redirect()->route('admin.roles.view', $role->id); } throw new DisplayException("Pengguna '{$user->username}' sudah menjadi anggota role ini."); } if ($user->id === $actor->id && !$actor->isMainAdmin()) { throw new DisplayException("Demi keamanan, Anda tidak diizinkan memindahkan Role akun Anda sendiri ke Role lain. Hubungi Admin Utama jika perlu perubahan."); } if (!$actor->isMainAdmin()) { $actorLevel = $actor->panelRoleLevel(); $maxAllowed = max(0, $actorLevel - 1); if ($role->level > $maxAllowed) { throw new DisplayException("Anda tidak berhak memasukkan user ke role Level {$role->level}. Batas Anda: Level $maxAllowed."); } if ($user->panelRoleLevel() >= $actorLevel && $user->id !== $actor->id) { throw new DisplayException("Anda tidak bisa mengubah role user yang setara atau lebih tinggi dari Anda."); } } $isMoving = $user->panel_role_id > 0; $user->update(['panel_role_id' => $role->id, 'root_admin' => true]); $actionWord = $isMoving ? 'dipindahkan' : 'ditambahkan'; $this->alert->success("Pengguna '{$user->username}' berhasil {$actionWord} ke role {$role->name}.")->flash(); return redirect()->route('admin.roles.view', $role->id); }
    public function removeUser(Request $request, PanelRole $role, User $user): RedirectResponse { $actor = $request->user(); if ($user->id === $actor->id && !$actor->isMainAdmin()) { throw new DisplayException("Demi keamanan, Anda tidak diizinkan keluar dari Role Anda."); } if ($user->isMainAdmin() && !$actor->isMainAdmin()) { throw new DisplayException("Anda tidak boleh menyentuh Admin Utama."); } if (!$actor->isMainAdmin()) { if ($role->level >= $actor->panelRoleLevel()) { throw new DisplayException("Akses Ditolak! Level user setara atau lebih tinggi."); } } $shouldRemainAdmin = $user->isMainAdmin(); $user->update(['panel_role_id' => 0, 'root_admin' => $shouldRemainAdmin]); $statusMsg = $shouldRemainAdmin ? "tetapi statusnya tetap sebagai Admin Utama." : "dan statusnya kini menjadi User Biasa."; $this->alert->success("Pengguna '{$user->username}' berhasil dikeluarkan dari role ini {$statusMsg}")->flash(); return redirect()->route('admin.roles.view', $role->id); }
}
PHPEOF

# 21
cat > database/migrations/2026_11_27_000001_create_panel_roles_table.php << 'PHPEOF'
<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Facades\DB;
return new class extends Migration {
    public function up(): void
    {
        if (Schema::hasTable('panel_roles')) return;
        Schema::create('panel_roles', function (Blueprint $table) { $table->id(); $table->string('name', 191); $table->unsignedInteger('level'); $table->boolean('is_system')->default(true); $table->timestamps(); });
        DB::table('panel_roles')->insertOrIgnore([
            ['name' => 'Admin Panel', 'level' => 1, 'is_system' => true, 'created_at' => now(), 'updated_at' => now()],
            ['name' => 'Partner Panel', 'level' => 2, 'is_system' => true, 'created_at' => now(), 'updated_at' => now()],
            ['name' => 'Owner Panel', 'level' => 3, 'is_system' => true, 'created_at' => now(), 'updated_at' => now()],
        ]);
    }
    public function down(): void { Schema::dropIfExists('panel_roles'); }
};
PHPEOF

# 22
cat > database/migrations/2026_11_27_000002_add_creator_id_and_panel_role_id_to_users.php << 'PHPEOF'
<?php
use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;
return new class extends Migration {
    public function up(): void
    {
        Schema::table('users', function (Blueprint $table) {
            if (!Schema::hasColumn('users', 'creator_id')) { $table->unsignedBigInteger('creator_id')->nullable()->after('root_admin'); $table->index('creator_id'); }
            if (!Schema::hasColumn('users', 'panel_role_id')) { $table->unsignedBigInteger('panel_role_id')->default(0)->after('creator_id'); }
        });
    }
    public function down(): void { Schema::table('users', function (Blueprint $table) { $table->dropIndex(['creator_id']); $table->dropColumn(['creator_id', 'panel_role_id']); }); }
};
PHPEOF

# 23
cat > database/seeders/PanelRoleSeeder.php << 'PHPEOF'
<?php
namespace Database\Seeders;
use Illuminate\Database\Seeder;
use Pterodactyl\Models\PanelRole;
class PanelRoleSeeder extends Seeder
{
    public function run(): void
    {
        $roles = [ ['id' => 1, 'name' => 'Admin Panel', 'level' => 1, 'is_system' => true], ['id' => 2, 'name' => 'Partner Panel', 'level' => 2, 'is_system' => true], ['id' => 3, 'name' => 'Owner Panel', 'level' => 3, 'is_system' => true], ];
        foreach ($roles as $role) { PanelRole::updateOrCreate(['id' => $role['id']], $role); }
    }
}
PHPEOF

# ==========================================
# 23. FILE: UserController API (Application)
# ==========================================
mkdir -p app/Http/Controllers/Api/Application/Users
cat > app/Http/Controllers/Api/Application/Users/UserController.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Controllers\Api\Application\Users;
use Illuminate\Database\Eloquent\Builder;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Pterodactyl\Models\User;
use Illuminate\Http\JsonResponse;
use Spatie\QueryBuilder\QueryBuilder;
use Pterodactyl\Services\Users\UserUpdateService;
use Pterodactyl\Services\Users\UserCreationService;
use Pterodactyl\Services\Users\UserDeletionService;
use Pterodactyl\Transformers\Api\Application\UserTransformer;
use Pterodactyl\Http\Requests\Api\Application\Users\GetUsersRequest;
use Pterodactyl\Http\Requests\Api\Application\Users\StoreUserRequest;
use Pterodactyl\Http\Requests\Api\Application\Users\DeleteUserRequest;
use Pterodactyl\Http\Requests\Api\Application\Users\UpdateUserRequest;
use Pterodactyl\Http\Controllers\Api\Application\ApplicationApiController;
class UserController extends ApplicationApiController
{
    public function __construct(private UserCreationService $creationService, private UserDeletionService $deletionService, private UserUpdateService $updateService)
    {
        parent::__construct();
        $this->middleware(function ($request, $next) {
            $user = $request->user();
            if (!$user || $user->isMainAdmin()) return $next($request);
            $targetUser = $request->route()->parameter('user');
            if ($targetUser instanceof User && $targetUser->id !== $user->id && $targetUser->creator_id !== $user->id) {
                throw new NotFoundHttpException();
            }
            return $next($request);
        });
    }
    public function index(GetUsersRequest $request): array
    {
        $users = QueryBuilder::for(User::query())->allowedFilters(['email', 'uuid', 'username', 'external_id'])->allowedSorts(['id', 'uuid'])->paginate($request->query('per_page') ?? 50);
        return $this->fractal->collection($users)->transformWith($this->getTransformer(UserTransformer::class))->toArray();
    }
    public function view(GetUsersRequest $request, User $user): array
    {
        return $this->fractal->item($user)->transformWith($this->getTransformer(UserTransformer::class))->toArray();
    }
    public function store(StoreUserRequest $request): JsonResponse
    {
        $user = $this->creationService->handle($request->validated());
        return $this->fractal->item($user)->transformWith($this->getTransformer(UserTransformer::class))->respond(201);
    }
    public function update(UpdateUserRequest $request, User $user): array
    {
        $user = $this->updateService->setUserLevel(User::USER_LEVEL_ADMIN)->handle($user, $request->validated());
        return $this->fractal->item($user)->transformWith($this->getTransformer(UserTransformer::class))->toArray();
    }
    public function delete(DeleteUserRequest $request, User $user): JsonResponse
    {
        $this->deletionService->handle($user);
        return new JsonResponse([], JsonResponse::HTTP_NO_CONTENT);
    }
}
PHPEOF

# ==========================================
# 24. FILE: UserController API (Client)
# ==========================================
mkdir -p app/Http/Controllers/Api/Client/Servers
cat > app/Http/Controllers/Api/Client/Servers/ServerController.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Controllers\Api\Client\Servers;
use Pterodactyl\Models\Server;
use Pterodactyl\Models\Permission;
use Pterodactyl\Transformers\Api\Client\ServerTransformer;
use Pterodactyl\Http\Controllers\Api\Client\ClientApiController;
use Pterodactyl\Http\Requests\Api\Client\GetServersRequest;
class ServerController extends ClientApiController
{
    public function __construct() { parent::__construct(); }
    public function index(GetServersRequest $request): array
    {
        $user = $request->user();
        $servers = $user->accessibleServers()->with('node', 'nest', 'egg')->paginate(50);
        return $this->fractal->collection($servers)->transformWith($this->getTransformer(ServerTransformer::class))->toArray();
    }
    public function view(GetServersRequest $request, Server $server): array
    {
        return $this->fractal->item($server)->transformWith($this->getTransformer(ServerTransformer::class))->toArray();
    }
}
PHPEOF

# ==========================================
# 25. FILE: EggController API (Application)
# ==========================================
mkdir -p app/Http/Controllers/Api/Application/Nests
cat > app/Http/Controllers/Api/Application/Nests/EggController.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Controllers\Api\Application\Nests;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Pterodactyl\Models\User;
use Pterodactyl\Models\Egg;
use Pterodactyl\Models\Nest;
use Pterodactyl\Transformers\Api\Application\EggTransformer;
use Pterodactyl\Http\Requests\Api\Application\Nests\Eggs\GetEggRequest;
use Pterodactyl\Http\Requests\Api\Application\Nests\Eggs\GetEggsRequest;
use Pterodactyl\Http\Controllers\Api\Application\ApplicationApiController;
class EggController extends ApplicationApiController
{
    public function __construct()
    {
        parent::__construct();
        $this->middleware(function ($request, $next) {
            $user = $request->user();
            if ($request->isMethod('GET')) return $next($request);
            if (!$user || !$user->isMainAdmin()) throw new AccessDeniedHttpException('Akses Ditolak! Anda bukan Admin Utama.');
            return $next($request);
        });
    }
    public function index(GetEggsRequest $request, Nest $nest): array
    {
        return $this->fractal->collection($nest->eggs)->transformWith($this->getTransformer(EggTransformer::class))->toArray();
    }
    public function view(GetEggRequest $request, Nest $nest, Egg $egg): array
    {
        return $this->fractal->item($egg)->transformWith($this->getTransformer(EggTransformer::class))->toArray();
    }
}
PHPEOF

# ==========================================
# 26. FILE: NestController API (Application)
# ==========================================
cat > app/Http/Controllers/Api/Application/Nests/NestController.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Controllers\Api\Application\Nests;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Pterodactyl\Models\User;
use Pterodactyl\Models\Nest;
use Pterodactyl\Contracts\Repository\NestRepositoryInterface;
use Pterodactyl\Transformers\Api\Application\NestTransformer;
use Pterodactyl\Http\Requests\Api\Application\Nests\GetNestsRequest;
use Pterodactyl\Http\Controllers\Api\Application\ApplicationApiController;
class NestController extends ApplicationApiController
{
    public function __construct(private NestRepositoryInterface $repository)
    {
        parent::__construct();
        $this->middleware(function ($request, $next) {
            $user = $request->user();
            if ($request->isMethod('GET')) return $next($request);
            if (!$user || !$user->isMainAdmin()) throw new AccessDeniedHttpException('Akses Ditolak! Anda bukan Admin Utama.');
            return $next($request);
        });
    }
    public function index(GetNestsRequest $request): array
    {
        $nests = $this->repository->paginated($request->query('per_page') ?? 50);
        return $this->fractal->collection($nests)->transformWith($this->getTransformer(NestTransformer::class))->toArray();
    }
    public function view(GetNestsRequest $request, Nest $nest): array
    {
        return $this->fractal->item($nest)->transformWith($this->getTransformer(NestTransformer::class))->toArray();
    }
}
PHPEOF

# ==========================================
# 27. FILE: NodeController API (Application)
# ==========================================
mkdir -p app/Http/Controllers/Api/Application/Nodes
cat > app/Http/Controllers/Api/Application/Nodes/NodeController.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Controllers\Api\Application\Nodes;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Pterodactyl\Models\User;
use Pterodactyl\Models\Node;
use Illuminate\Http\JsonResponse;
use Spatie\QueryBuilder\QueryBuilder;
use Pterodactyl\Services\Nodes\NodeUpdateService;
use Pterodactyl\Services\Nodes\NodeCreationService;
use Pterodactyl\Services\Nodes\NodeDeletionService;
use Pterodactyl\Transformers\Api\Application\NodeTransformer;
use Pterodactyl\Http\Requests\Api\Application\Nodes\GetNodeRequest;
use Pterodactyl\Http\Requests\Api\Application\Nodes\GetNodesRequest;
use Pterodactyl\Http\Requests\Api\Application\Nodes\StoreNodeRequest;
use Pterodactyl\Http\Requests\Api\Application\Nodes\DeleteNodeRequest;
use Pterodactyl\Http\Requests\Api\Application\Nodes\UpdateNodeRequest;
use Pterodactyl\Http\Controllers\Api\Application\ApplicationApiController;
class NodeController extends ApplicationApiController
{
    public function __construct(private NodeCreationService $creationService, private NodeDeletionService $deletionService, private NodeUpdateService $updateService)
    {
        parent::__construct();
        $this->middleware(function ($request, $next) {
            $user = $request->user();
            if ($request->isMethod('GET')) return $next($request);
            if (!$user || !$user->isMainAdmin()) throw new AccessDeniedHttpException('Akses Ditolak! Anda bukan Admin Utama.');
            return $next($request);
        });
    }
    public function index(GetNodesRequest $request): array
    {
        $nodes = QueryBuilder::for(Node::query())->allowedFilters(['uuid', 'name', 'fqdn', 'daemon_token_id'])->allowedSorts(['id', 'uuid', 'memory', 'disk'])->paginate($request->query('per_page') ?? 50);
        return $this->fractal->collection($nodes)->transformWith($this->getTransformer(NodeTransformer::class))->toArray();
    }
    public function view(GetNodeRequest $request, Node $node): array
    {
        return $this->fractal->item($node)->transformWith($this->getTransformer(NodeTransformer::class))->toArray();
    }
    public function store(StoreNodeRequest $request): JsonResponse
    {
        $node = $this->creationService->handle($request->validated());
        return $this->fractal->item($node)->transformWith($this->getTransformer(NodeTransformer::class))->addMeta(['resource' => route('api.application.nodes.view', ['node' => $node->id])])->respond(201);
    }
    public function update(UpdateNodeRequest $request, Node $node): array
    {
        $node = $this->updateService->handle($node, $request->validated(), $request->input('reset_secret') === true);
        return $this->fractal->item($node)->transformWith($this->getTransformer(NodeTransformer::class))->toArray();
    }
    public function delete(DeleteNodeRequest $request, Node $node): JsonResponse
    {
        $this->deletionService->handle($node);
        return new JsonResponse([], JsonResponse::HTTP_NO_CONTENT);
    }
}
PHPEOF

# ==========================================
# 28. FILE: LocationController API (Application)
# ==========================================
mkdir -p app/Http/Controllers/Api/Application/Locations
cat > app/Http/Controllers/Api/Application/Locations/LocationController.php << 'PHPEOF'
<?php
namespace Pterodactyl\Http\Controllers\Api\Application\Locations;
use Symfony\Component\HttpKernel\Exception\AccessDeniedHttpException;
use Pterodactyl\Models\User;
use Illuminate\Http\Response;
use Pterodactyl\Models\Location;
use Illuminate\Http\JsonResponse;
use Spatie\QueryBuilder\QueryBuilder;
use Pterodactyl\Services\Locations\LocationUpdateService;
use Pterodactyl\Services\Locations\LocationCreationService;
use Pterodactyl\Services\Locations\LocationDeletionService;
use Pterodactyl\Transformers\Api\Application\LocationTransformer;
use Pterodactyl\Http\Controllers\Api\Application\ApplicationApiController;
use Pterodactyl\Http\Requests\Api\Application\Locations\GetLocationRequest;
use Pterodactyl\Http\Requests\Api\Application\Locations\GetLocationsRequest;
use Pterodactyl\Http\Requests\Api\Application\Locations\StoreLocationRequest;
use Pterodactyl\Http\Requests\Api\Application\Locations\DeleteLocationRequest;
use Pterodactyl\Http\Requests\Api\Application\Locations\UpdateLocationRequest;
class LocationController extends ApplicationApiController
{
    public function __construct(private LocationCreationService $creationService, private LocationDeletionService $deletionService, private LocationUpdateService $updateService)
    {
        parent::__construct();
        $this->middleware(function ($request, $next) {
            $user = $request->user();
            if ($request->isMethod('GET')) return $next($request);
            if (!$user || !$user->isMainAdmin()) throw new AccessDeniedHttpException('Akses Ditolak! Anda bukan Admin Utama.');
            return $next($request);
        });
    }
    public function index(GetLocationsRequest $request): array
    {
        $locations = QueryBuilder::for(Location::query())->allowedFilters(['short', 'long'])->allowedSorts(['id'])->paginate($request->query('per_page') ?? 50);
        return $this->fractal->collection($locations)->transformWith($this->getTransformer(LocationTransformer::class))->toArray();
    }
    public function view(GetLocationRequest $request, Location $location): array
    {
        return $this->fractal->item($location)->transformWith($this->getTransformer(LocationTransformer::class))->toArray();
    }
    public function store(StoreLocationRequest $request): JsonResponse
    {
        $location = $this->creationService->handle($request->validated());
        return $this->fractal->item($location)->transformWith($this->getTransformer(LocationTransformer::class))->addMeta(['resource' => route('api.application.locations.view', ['location' => $location->id])])->respond(201);
    }
    public function update(UpdateLocationRequest $request, Location $location): array
    {
        $location = $this->updateService->handle($location, $request->validated());
        return $this->fractal->item($location)->transformWith($this->getTransformer(LocationTransformer::class))->toArray();
    }
    public function delete(DeleteLocationRequest $request, Location $location): Response
    {
        $this->deletionService->handle($location);
        return response('', 204);
    }
}
PHPEOF

echo "⚙️ Menjalankan migrasi & seeder..."
php artisan migrate --force
php artisan db:seed --class=PanelRoleSeeder --force
php artisan optimize:clear

chown -R www-data:www-data "$PANEL_DIR/app" "$PANEL_DIR/database" 2>/dev/null || true
echo "✅ SANZY PROTECT FULL BERHASIL DIPASANG!"
