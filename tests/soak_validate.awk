# Loaded after stress_validate.awk; shares its strict numeric/field parser.
# Each soak round is one replay, checked as a stress run (3.59.0: the
# threaded backend benchmark went with the threads).
END {
	if (!unsigned_integer(rounds) || rounds + 0 < 3 || rounds + 0 > 20)
		fail("NTPGEO_SOAK_ROUNDS must be an integer from 3 to 20")
	if (errors) exit 1
}
