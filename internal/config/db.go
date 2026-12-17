package config

import (
	"context"
	"database/sql"
	"embed"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"
	"github.com/mattn/go-sqlite3"
	"github.com/rs/zerolog/log"
)

//go:embed migrations/sqlite/*.sql
var sqliteMigrationFS embed.FS

//go:embed migrations/postgres/*.sql
var postgresMigrationFS embed.FS

// GateDB wraps *sqlx.DB with auto-rebind for dialect portability.
// All application code should use *GateDB instead of *sqlx.DB so that
// placeholder syntax (? vs $1) is handled transparently.
type GateDB struct {
	*sqlx.DB
}

func (db *GateDB) Exec(query string, args ...any) (sql.Result, error) {
	return db.DB.Exec(db.Rebind(query), args...)
}

func (db *GateDB) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return db.DB.ExecContext(ctx, db.Rebind(query), args...)
}

func (db *GateDB) Get(dest any, query string, args ...any) error {
	return db.DB.Get(dest, db.Rebind(query), args...)
}

func (db *GateDB) GetContext(ctx context.Context, dest any, query string, args ...any) error {
	return db.DB.GetContext(ctx, dest, db.Rebind(query), args...)
}

func (db *GateDB) Select(dest any, query string, args ...any) error {
	return db.DB.Select(dest, db.Rebind(query), args...)
}

func (db *GateDB) SelectContext(ctx context.Context, dest any, query string, args ...any) error {
	return db.DB.SelectContext(ctx, dest, db.Rebind(query), args...)
}

func (db *GateDB) Query(query string, args ...any) (*sql.Rows, error) {
	return db.DB.Query(db.Rebind(query), args...)
}

func (db *GateDB) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return db.DB.QueryContext(ctx, db.Rebind(query), args...)
}

func (db *GateDB) QueryRow(query string, args ...any) *sql.Row {
	return db.DB.QueryRow(db.Rebind(query), args...)
}

func (db *GateDB) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return db.DB.QueryRowContext(ctx, db.Rebind(query), args...)
}

func (db *GateDB) QueryRowxContext(ctx context.Context, query string, args ...any) *sqlx.Row {
	return db.DB.QueryRowxContext(ctx, db.Rebind(query), args...)
}

func (db *GateDB) QueryRowx(query string, args ...any) *sqlx.Row {
	return db.DB.QueryRowx(db.Rebind(query), args...)
}

func (db *GateDB) Queryx(query string, args ...any) (*sqlx.Rows, error) {
	return db.DB.Queryx(db.Rebind(query), args...)
}

func (db *GateDB) QueryxContext(ctx context.Context, query string, args ...any) (*sqlx.Rows, error) {
	return db.DB.QueryxContext(ctx, db.Rebind(query), args...)
}

// Beginx starts a transaction and returns a GateTx with auto-rebind.
func (db *GateDB) Beginx() (*GateTx, error) {
	tx, err := db.DB.Beginx()
	if err != nil {
		return nil, err
	}
	return &GateTx{Tx: tx}, nil
}

// BeginTxx starts a transaction with context and options, returning a GateTx with auto-rebind.
func (db *GateDB) BeginTxx(ctx context.Context, opts *sql.TxOptions) (*GateTx, error) {
	tx, err := db.DB.BeginTxx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &GateTx{Tx: tx}, nil
}

// GateTx wraps *sqlx.Tx with auto-rebind for dialect portability.
type GateTx struct {
	*sqlx.Tx
}

func (tx *GateTx) Exec(query string, args ...any) (sql.Result, error) {
	return tx.Tx.Exec(tx.Rebind(query), args...)
}

func (tx *GateTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return tx.Tx.ExecContext(ctx, tx.Rebind(query), args...)
}

// Every query method below rebinds, so a transaction behaves like GateDB: a
// method that fell through to the embedded *sqlx.Tx would send a literal `?`
// to PostgreSQL. Rebind is idempotent, so callers that already pass
// tx.Rebind(query) are unaffected.

func (tx *GateTx) Query(query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.Query(tx.Rebind(query), args...)
}

func (tx *GateTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return tx.Tx.QueryContext(ctx, tx.Rebind(query), args...)
}

func (tx *GateTx) QueryRow(query string, args ...any) *sql.Row {
	return tx.Tx.QueryRow(tx.Rebind(query), args...)
}

func (tx *GateTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return tx.Tx.QueryRowContext(ctx, tx.Rebind(query), args...)
}

func (tx *GateTx) Queryx(query string, args ...any) (*sqlx.Rows, error) {
	return tx.Tx.Queryx(tx.Rebind(query), args...)
}

func (tx *GateTx) QueryxContext(ctx context.Context, query string, args ...any) (*sqlx.Rows, error) {
	return tx.Tx.QueryxContext(ctx, tx.Rebind(query), args...)
}

func (tx *GateTx) QueryRowx(query string, args ...any) *sqlx.Row {
	return tx.Tx.QueryRowx(tx.Rebind(query), args...)
}

func (tx *GateTx) QueryRowxContext(ctx context.Context, query string, args ...any) *sqlx.Row {
	return tx.Tx.QueryRowxContext(ctx, tx.Rebind(query), args...)
}

func (tx *GateTx) Get(dest any, query string, args ...any) error {
	return tx.Tx.Get(dest, tx.Rebind(query), args...)
}

func (tx *GateTx) GetContext(ctx context.Context, dest any, query string, args ...any) error {
	return tx.Tx.GetContext(ctx, dest, tx.Rebind(query), args...)
}

func (tx *GateTx) Select(dest any, query string, args ...any) error {
	return tx.Tx.Select(dest, tx.Rebind(query), args...)
}

func (tx *GateTx) SelectContext(ctx context.Context, dest any, query string, args ...any) error {
	return tx.Tx.SelectContext(ctx, dest, tx.Rebind(query), args...)
}

// readMigrations reads SQL migration files from the given embed.FS and subdirectory.
func readMigrations(fs embed.FS, dir string) ([]string, error) {
	entries, err := fs.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("config: reading migrations dir %s: %w", dir, err)
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	var sqls []string
	for _, name := range names {
		data, err := fs.ReadFile(dir + "/" + name)
		if err != nil {
			return nil, fmt.Errorf("config: reading migration %s: %w", name, err)
		}
		sqls = append(sqls, string(data))
	}
	return sqls, nil
}

// schemaHooks run right after the SQL body of the migration with the given
// version (file index) in the given directory. They hold schema changes that
// SQL alone cannot make idempotent.
var schemaHooks = map[string]map[int]func(*sqlx.DB) error{
	"migrations/sqlite": {47: addSQLiteColumnFunc("artifact_status", "rescan_attempts", "INTEGER NOT NULL DEFAULT 0")},
}

// addSQLiteColumnFunc returns a hook that adds a column unless it exists.
// Unlike a table rebuild, ADD COLUMN does not re-check foreign keys of
// existing rows.
func addSQLiteColumnFunc(table, column, decl string) func(*sqlx.DB) error {
	return func(db *sqlx.DB) error {
		var n int
		if err := db.Get(&n, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column); err != nil {
			return fmt.Errorf("checking column %s.%s: %w", table, column, err)
		}
		if n > 0 {
			return nil
		}
		if _, err := db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, decl)); err != nil {
			return fmt.Errorf("adding column %s.%s: %w", table, column, err)
		}
		return nil
	}
}

// runMigrations applies unapplied migrations to the database.
func runMigrations(db *sqlx.DB, fs embed.FS, dir string) error {
	// Ensure schema_migrations table exists (bootstrap).
	// Use ANSI SQL compatible syntax for both backends.
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
		version    INTEGER PRIMARY KEY,
		applied_at TIMESTAMP NOT NULL
	)`); err != nil {
		return fmt.Errorf("config: creating schema_migrations: %w", err)
	}

	migrations, err := readMigrations(fs, dir)
	if err != nil {
		return err
	}
	for i, sql := range migrations {
		version := i + 1
		var count int
		_ = db.Get(&count, db.Rebind("SELECT COUNT(*) FROM schema_migrations WHERE version = ?"), version)
		if count > 0 {
			continue
		}
		if _, err := db.Exec(sql); err != nil {
			return fmt.Errorf("config: running migration %d: %w", version, err)
		}
		if hook := schemaHooks[dir][version]; hook != nil {
			if err := hook(db); err != nil {
				return fmt.Errorf("config: running migration %d: %w", version, err)
			}
		}
		db.Exec(db.Rebind("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)"), version, time.Now().UTC()) //nolint:errcheck
	}
	return nil
}

// InitDB creates a database connection based on the configured backend.
// It returns a *GateDB that auto-rebinds placeholder syntax.
func InitDB(cfg DatabaseConfig) (*GateDB, error) {
	switch cfg.Backend {
	case "postgres":
		return initPostgres(cfg.Postgres)
	case "sqlite", "":
		return initSQLite(cfg.SQLite)
	default:
		return nil, fmt.Errorf("config: unknown database backend: %s", cfg.Backend)
	}
}

// sqliteDriverName is the database/sql driver used by initSQLite. It is the
// mattn/go-sqlite3 driver with a ConnectHook that applies sqliteConnPragmas
// to every new connection the pool opens.
const sqliteDriverName = "sqlite3_gate"

// sqliteConnPragmas are applied to every SQLite connection. foreign_keys and
// busy_timeout are per-connection settings: executing them once through the
// pool would configure a single connection only. journal_mode=WAL persists in
// the database file, so repeating it is a cheap no-op (an in-memory database
// reports "memory" and ignores it). A read-only DSN (mode=ro) on a database
// that is not already in WAL mode fails the journal_mode pragma, and with it
// every connection.
var sqliteConnPragmas = []string{
	"PRAGMA journal_mode=WAL",
	"PRAGMA foreign_keys=ON",
	"PRAGMA busy_timeout=5000",
}

func init() {
	sql.Register(sqliteDriverName, &sqlite3.SQLiteDriver{ConnectHook: applySQLiteConnPragmas})
	// sqlx does not know the custom driver name; give it SQLite's "?" bindvar.
	sqlx.BindDriver(sqliteDriverName, sqlx.QUESTION)
}

// applySQLiteConnPragmas is the ConnectHook of sqliteDriverName.
func applySQLiteConnPragmas(conn *sqlite3.SQLiteConn) error {
	for _, pragma := range sqliteConnPragmas {
		if _, err := conn.Exec(pragma, nil); err != nil {
			return fmt.Errorf("config: setting sqlite pragma %q: %w", pragma, err)
		}
	}
	return nil
}

func initSQLite(cfg SQLiteConfig) (*GateDB, error) {
	db, err := sqlx.Open(sqliteDriverName, cfg.Path)
	if err != nil {
		return nil, fmt.Errorf("config: opening database %s: %w", cfg.Path, err)
	}
	// Open is lazy: force the first connection so a bad path or a failing
	// pragma surfaces here rather than on the first query.
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("config: connecting to database %s: %w", cfg.Path, err)
	}

	if err := runMigrations(db, sqliteMigrationFS, "migrations/sqlite"); err != nil {
		db.Close()
		return nil, err
	}
	if err := runDataMigrations(db); err != nil {
		db.Close()
		return nil, err
	}

	return &GateDB{db}, nil
}

func initPostgres(cfg PostgresConfig) (*GateDB, error) {
	db, err := sqlx.Open("postgres", cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("config: opening postgres database: %w", err)
	}

	// Connection pool settings with defaults.
	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 25
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 5
	}
	connMaxLifetime := 5 * time.Minute
	if cfg.ConnMaxLifetime != "" {
		d, err := time.ParseDuration(cfg.ConnMaxLifetime)
		if err != nil {
			db.Close()
			return nil, fmt.Errorf("config: parsing conn_max_lifetime %q: %w", cfg.ConnMaxLifetime, err)
		}
		connMaxLifetime = d
	}

	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxIdle)
	db.SetConnMaxLifetime(connMaxLifetime)

	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("config: pinging postgres: %w", err)
	}
	log.Info().Int("max_open_conns", maxOpen).Int("max_idle_conns", maxIdle).Dur("conn_max_lifetime", connMaxLifetime).Msg("postgres connection pool configured")

	err = withPostgresMigrationLock(cfg.DSN, postgresMigrationLockTimeout, func() error {
		if err := runMigrations(db, postgresMigrationFS, "migrations/postgres"); err != nil {
			return err
		}
		return runDataMigrations(db)
	})
	if err != nil {
		db.Close()
		return nil, err
	}

	return &GateDB{db}, nil
}

// postgresMigrationLockKey is the pg_advisory_lock key that serialises schema
// and data migrations across replicas (ASCII "sgw-mig").
const postgresMigrationLockKey int64 = 0x7367772d6d6967

const (
	// postgresMigrationLockTimeout bounds how long a replica waits for another
	// replica's migrations before it gives up and fails startup.
	postgresMigrationLockTimeout = 15 * time.Minute
	// postgresMigrationLockConnectTimeout bounds dialling the lock connection.
	postgresMigrationLockConnectTimeout = 30 * time.Second
	postgresMigrationLockPoll           = 2 * time.Second
	postgresMigrationLockLogEvery       = 30 * time.Second
)

// withPostgresMigrationLock runs fn while holding a session-level PostgreSQL
// advisory lock, so replicas starting together apply migrations one after
// another: the first applies them, the others wait and then find them all
// recorded. Without it the second replica fails on the schema_migrations /
// data_migrations primary key or on a half-applied migration and needs a
// restart.
//
// The lock is taken on a dedicated connection (not one from the application
// pool, which may be sized 1), dialled within
// postgresMigrationLockConnectTimeout, and polled with pg_try_advisory_lock
// until timeout; a waiting replica logs "waiting for migration lock" with the
// holder's pid every postgresMigrationLockLogEvery. On timeout startup fails
// with an error naming the holder. The lock is released when fn returns or
// the connection closes. SQLite is single-node and needs no lock.
//
// Waiting is bounded by timeout even on a half-open lock connection: the
// polling queries run with a context carrying the overall deadline, and the
// socket itself carries that deadline as a read/write deadline until the lock
// is acquired (lib/pq only sends a CancelRequest on context expiry and keeps
// waiting for the server's answer, which never arrives on a dead socket).
// The socket is a boundedConn, so lib/pq's own connect_timeout deadline (reset
// to none after the startup handshake) cannot lift that bound. Once the lock
// is held the bound is cleared, so long migrations keep the lock connection
// alive.
func withPostgresMigrationLock(dsn string, timeout time.Duration, fn func() error) error {
	// pq.NewConnector + sql.OpenDB, not sql.Open: only a driver.Connector
	// passes the context to the dial, so the connect timeout below applies.
	connector, err := pq.NewConnector(dsn)
	if err != nil {
		// The pq parse error can quote DSN fragments (credentials): not wrapped.
		return fmt.Errorf("config: parsing migration lock DSN failed")
	}
	start := time.Now()
	deadline := start.Add(timeout)
	dialer := &migrationLockDialer{deadline: deadline}
	connector.Dialer(dialer)
	lockDB := sql.OpenDB(connector)
	defer lockDB.Close()
	lockDB.SetMaxOpenConns(1)

	connCtx, cancel := context.WithTimeout(context.Background(), postgresMigrationLockConnectTimeout)
	conn, err := lockDB.Conn(connCtx)
	cancel()
	if err != nil {
		return fmt.Errorf("config: migration lock connection: %w", err)
	}
	defer conn.Close()

	ctx, cancelPoll := context.WithDeadline(context.Background(), deadline)
	defer cancelPoll()
	var lastLog time.Time
	for {
		var got bool
		if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, postgresMigrationLockKey).Scan(&got); err != nil {
			if !time.Now().Before(deadline) {
				return fmt.Errorf("config: timed out after %s waiting for the database migration lock (lock connection unresponsive): %w", timeout, err)
			}
			return fmt.Errorf("config: acquiring migration lock: %w", err)
		}
		if got {
			break
		}
		holder := migrationLockHolder(ctx, conn)
		if !time.Now().Before(deadline) {
			return fmt.Errorf("config: timed out after %s waiting for the database migration lock (held by backend pid %s; another replica is migrating or hung — check pg_stat_activity)", timeout, holder)
		}
		if time.Since(lastLog) >= postgresMigrationLockLogEvery {
			log.Warn().Str("holder_pid", holder).Dur("waited", time.Since(start)).Dur("timeout", timeout).
				Msg("waiting for migration lock held by another replica")
			lastLog = time.Now()
		}
		wait := postgresMigrationLockPoll
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		time.Sleep(wait)
	}
	// Lock held: the lock connection must now outlive any migration.
	dialer.clearDeadline()
	defer conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, postgresMigrationLockKey) //nolint:errcheck
	return fn()
}

// migrationLockDialer is the pq.Dialer of the migration lock connection. Every
// connection it dials is wrapped in a boundedConn whose deadline can never be
// later than deadline (nor cleared) until clearDeadline, so a half-open
// socket cannot block the lock wait past it. The wrapper matters: lib/pq sets
// its own deadline for connect_timeout and resets it to zero after the
// startup handshake, which would otherwise drop a plain SetDeadline.
type migrationLockDialer struct {
	deadline time.Time
	mu       sync.Mutex
	conns    []*boundedConn
	cleared  bool
}

func (d *migrationLockDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *migrationLockDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return d.DialContext(ctx, network, address)
}

func (d *migrationLockDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	var nd net.Dialer
	c, err := nd.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	bc := &boundedConn{Conn: c, deadline: d.deadline, bounded: !d.cleared}
	if bc.bounded {
		if err := c.SetDeadline(d.deadline); err != nil {
			c.Close()
			return nil, err
		}
		d.conns = append(d.conns, bc)
	}
	return bc, nil
}

// clearDeadline lifts the bound and removes the deadline from every dialled
// connection.
func (d *migrationLockDialer) clearDeadline() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cleared = true
	for _, c := range d.conns {
		c.unbound()
	}
	d.conns = nil
}

// boundedConn clamps every deadline set on it to min(t, deadline) — a zero
// t (no deadline) becomes deadline — while bounded is true.
type boundedConn struct {
	net.Conn
	mu       sync.Mutex
	deadline time.Time
	bounded  bool
}

func (c *boundedConn) clamp(t time.Time) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bounded && (t.IsZero() || t.After(c.deadline)) {
		return c.deadline
	}
	return t
}

func (c *boundedConn) unbound() {
	c.mu.Lock()
	c.bounded = false
	c.mu.Unlock()
	_ = c.Conn.SetDeadline(time.Time{})
}

func (c *boundedConn) SetDeadline(t time.Time) error      { return c.Conn.SetDeadline(c.clamp(t)) }
func (c *boundedConn) SetReadDeadline(t time.Time) error  { return c.Conn.SetReadDeadline(c.clamp(t)) }
func (c *boundedConn) SetWriteDeadline(t time.Time) error { return c.Conn.SetWriteDeadline(c.clamp(t)) }

// migrationLockHolder returns the backend pid holding the migration lock, or
// "unknown". A bigint advisory key shows in pg_locks as classid (high 32 bits)
// + objid (low 32 bits) with objsubid = 1.
func migrationLockHolder(ctx context.Context, conn *sql.Conn) string {
	var pid int64
	err := conn.QueryRowContext(ctx,
		`SELECT pid FROM pg_locks
		  WHERE locktype = 'advisory' AND granted AND objsubid = 1
		    AND classid = ($1::bigint)::oid AND objid = ($2::bigint)::oid
		  LIMIT 1`,
		postgresMigrationLockKey>>32, postgresMigrationLockKey&0xffffffff).Scan(&pid)
	if err != nil {
		return "unknown"
	}
	return fmt.Sprintf("%d", pid)
}

// SQLiteMemoryConfig returns a DatabaseConfig for an in-memory SQLite database.
// Intended for use in tests.
func SQLiteMemoryConfig() DatabaseConfig {
	return DatabaseConfig{
		Backend: "sqlite",
		SQLite:  SQLiteConfig{Path: ":memory:"},
	}
}
