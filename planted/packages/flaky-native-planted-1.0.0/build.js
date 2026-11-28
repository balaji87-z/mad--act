// Stands for a package that fails to build on the build machine, so that the
// install step of a planted project fails part-way.
console.error("flaky-native-planted: could not build on this machine (planted failure)");
process.exit(1);
