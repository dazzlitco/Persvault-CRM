import { sqliteTable, text, integer, index } from 'drizzle-orm/sqlite-core';
export const users = sqliteTable('users', {
  id: text('id').primaryKey(),
  email: text('email').notNull().unique(),
  phone: text('phone').unique(),
  salt: text('salt').notNull(),
  verifier: text('verifier').notNull(),
  pinSalt: text('pin_salt'),
  pinVerifier: text('pin_verifier'),
  iv: text('iv').notNull(),
  cipher: text('cipher').notNull(),
  revision: integer('revision').notNull().default(0),
  // key_version 1: legacy, vault key derived directly from the password.
  // key_version 2: random vault key wrapped by password KEK + recovery KEK.
  keyVersion: integer('key_version').notNull().default(1),
  wrappedKeyIv: text('wrapped_key_iv'),
  wrappedKey: text('wrapped_key'),
  recoverySalt: text('recovery_salt'),
  recoveryVerifier: text('recovery_verifier'),
  recoveryWrappedKeyIv: text('recovery_wrapped_key_iv'),
  recoveryWrappedKey: text('recovery_wrapped_key'),
  emailVerifiedAt: integer('email_verified_at'),
});
export const sessions = sqliteTable('sessions', {
  token: text('token').primaryKey(),
  userId: text('user_id')
    .notNull()
    .references(() => users.id),
  expires: integer('expires').notNull(),
  secondVerified: integer('second_verified').notNull().default(0),
});
export const attempts = sqliteTable('attempts', {
  key: text('key').primaryKey(),
  count: integer('count').notNull(),
  expires: integer('expires').notNull(),
});
export const resetCodes = sqliteTable(
  'reset_codes',
  {
    id: text('id').primaryKey(),
    userId: text('user_id')
      .notNull()
      .references(() => users.id),
    purpose: text('purpose').notNull(),
    codeHash: text('code_hash').notNull(),
    expires: integer('expires').notNull(),
    attempts: integer('attempts').notNull().default(0),
    usedAt: integer('used_at'),
    createdAt: integer('created_at').notNull(),
  },
  (table) => [index('reset_codes_user_purpose_idx').on(table.userId, table.purpose)],
);
