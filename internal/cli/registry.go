package cli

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
	}
}
