import fs from 'fs';
import path from 'path';

export interface SqliteStatementLike {
  run: (...params: unknown[]) => { changes: number; lastInsertRowid: number | bigint };
  get: (...params: unknown[]) => unknown;
  all: (...params: unknown[]) => unknown[];
}

export interface SqliteDatabaseLike {
  pragma: (sql: string, options?: { simple?: boolean }) => unknown;
  exec: (sql: string) => unknown;
  prepare: (sql: string) => SqliteStatementLike;
  transaction: <T extends (...args: any[]) => any>(fn: T) => T;
  backup: (destination: string) => Promise<unknown>;
  close: () => void;
}

function createNodeSqliteWrapper(dbPath: string): SqliteDatabaseLike {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { DatabaseSync } = require('node:sqlite') as {
    DatabaseSync: new (p: string) => {
      exec: (sql: string) => void;
      prepare: (sql: string) => {
        run: (...params: unknown[]) => { changes: number | bigint; lastInsertRowid: number | bigint };
        get: (...params: unknown[]) => unknown;
        all: (...params: unknown[]) => unknown[];
      };
      close: () => void;
    };
  };

  const dir = path.dirname(dbPath);
  if (dir && dir !== '.' && !fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  const db = new DatabaseSync(dbPath);

  return {
    pragma(sql: string, _options?: { simple?: boolean }) {
      db.exec(`PRAGMA ${sql}`);
      return undefined;
    },
    exec(sql: string) {
      db.exec(sql);
      return undefined;
    },
    prepare(sql: string): SqliteStatementLike {
      const stmt = db.prepare(sql);
      return {
        run(...params: unknown[]) {
          const res = stmt.run(...params);
          return {
            changes: Number(res?.changes ?? 0),
            lastInsertRowid: res?.lastInsertRowid ?? 0
          };
        },
        get(...params: unknown[]) {
          const row = stmt.get(...params);
          return row && typeof row === 'object' ? { ...(row as Record<string, unknown>) } : row;
        },
        all(...params: unknown[]) {
          return stmt.all(...params).map((row) =>
            row && typeof row === 'object' ? { ...(row as Record<string, unknown>) } : row
          );
        }
      };
    },
    transaction<T extends (...args: any[]) => any>(fn: T): T {
      return ((...args: Parameters<T>): ReturnType<T> => {
        db.exec('BEGIN IMMEDIATE');
        try {
          const result = fn(...args);
          db.exec('COMMIT');
          return result;
        } catch (err) {
          try {
            db.exec('ROLLBACK');
          } catch {
            // ignore rollback errors
          }
          throw err;
        }
      }) as T;
    },
    async backup(destination: string) {
      const destDir = path.dirname(destination);
      if (destDir && destDir !== '.' && !fs.existsSync(destDir)) {
        fs.mkdirSync(destDir, { recursive: true });
      }
      db.prepare('VACUUM INTO ?').run(destination);
    },
    close() {
      db.close();
    }
  };
}

export function openSqliteDatabase(dbPath: string): SqliteDatabaseLike {
  try {
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const BetterSqlite3 = require('better-sqlite3') as new (p: string) => SqliteDatabaseLike;
    return new BetterSqlite3(dbPath);
  } catch (err) {
    // Fallback to Node.js built-in node:sqlite when native better-sqlite3 binary is unavailable
    try {
      return createNodeSqliteWrapper(dbPath);
    } catch {
      throw err;
    }
  }
}
