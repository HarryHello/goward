// Package testfixture provides the loopback fixtures used by the GOST
// integration tests:
//
//   - TCP and UDP echo servers ([StartTCPEcho], [StartUDPEcho]);
//   - free port allocation outside the production pool ([FreePort], [FreePorts]);
//   - a harness around the real GOST binary ([StartGost]).
//
// Every fixture binds 127.0.0.1 only, never binds a port from the production
// forwarding pool (30000-30019), and registers its own shutdown with
// t.Cleanup, so no fixture outlives the test that created it.
package testfixture
