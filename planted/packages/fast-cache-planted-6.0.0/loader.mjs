// The stand-in for malware in the planted test organisation of mad-act.
// A real poisoned package would read the secrets of the build machine here
// and send them away. This prints two lines and does nothing else.
console.log("PLANTED: the install script of fast-cache-planted 6.0.0 ran on this machine.");
console.log("PLANTED: real malware would now contact a server such as example-exfil.invalid");
