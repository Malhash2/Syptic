package cli

// Returns the CLI command map with help, vault setup, and secret commands.
func defaultRegistry() map[string]command {
	return map[string]command{
		"help": {
			args:     "[command]",
			summary:  "Show available commands",
			callback: (*App).runHelp,
		},
		"init": {
			summary:  "Create a new vault",
			callback: (*App).runInit,
		},
		"unlock": {
			summary:  "Unlock the vault and show its secret count",
			callback: (*App).runUnlock,
		},
		"add": {
			args:     "[flags] <key> [value]",
			summary:  "Add or update a secret",
			callback: (*App).runAdd,
		},
		"list": {
			args:     "[flags]",
			summary:  "List stored secrets",
			callback: (*App).runList,
		},
		"get": {
			args:     "[flags] <key>",
			summary:  "Print a secret value",
			callback: (*App).runGet,
		},
		"remove": {
			args:     "[flags] <key>",
			summary:  "Remove a secret",
			callback: (*App).runRemove,
		},
		"passwd": {
			summary:  "Change the vault passphrase",
			callback: (*App).runPasswd,
		},
	}
}
