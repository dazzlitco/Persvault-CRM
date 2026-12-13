CREATE TABLE `reset_codes` (
	`id` text PRIMARY KEY NOT NULL,
	`user_id` text NOT NULL,
	`purpose` text NOT NULL,
	`code_hash` text NOT NULL,
	`expires` integer NOT NULL,
	`attempts` integer DEFAULT 0 NOT NULL,
	`used_at` integer,
	`created_at` integer NOT NULL,
	FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON UPDATE no action ON DELETE no action
);
--> statement-breakpoint
CREATE INDEX `reset_codes_user_purpose_idx` ON `reset_codes` (`user_id`,`purpose`);--> statement-breakpoint
ALTER TABLE `users` ADD `key_version` integer DEFAULT 1 NOT NULL;--> statement-breakpoint
ALTER TABLE `users` ADD `wrapped_key_iv` text;--> statement-breakpoint
ALTER TABLE `users` ADD `wrapped_key` text;--> statement-breakpoint
ALTER TABLE `users` ADD `recovery_salt` text;--> statement-breakpoint
ALTER TABLE `users` ADD `recovery_verifier` text;--> statement-breakpoint
ALTER TABLE `users` ADD `recovery_wrapped_key_iv` text;--> statement-breakpoint
ALTER TABLE `users` ADD `recovery_wrapped_key` text;--> statement-breakpoint
ALTER TABLE `users` ADD `email_verified_at` integer;