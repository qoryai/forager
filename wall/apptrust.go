package wall

// appTrustMounts are the --mount flags of the run's store binds for the app container,
// whose docker create so far is args: those of [dockerEnclosure.trustMounts], but none
// at or inside [appWorkspace], which nest gives to the wall's user and CopyApp writes.
//
// The app's command drives the app container's Docker daemon with no filter, so a
// container it starts may reach these binds. Each bind holds the run's copy of a store,
// read-only, as the bundle's bind does, and opens no way in that the bundle's bind does
// not: the security round on these binds kept them. To remove them, delete this file,
// its test and the one call in [dockerEnclosure.CreateApp].
func (e *dockerEnclosure) appTrustMounts(args []string) []string {
	var out []string
	all := e.trustMounts(args)
	for i := 0; i+1 < len(all); i += 2 {
		if under(appWorkspace, mountPlace(all[i+1])) {
			continue
		}
		out = append(out, all[i], all[i+1])
	}
	return out
}
