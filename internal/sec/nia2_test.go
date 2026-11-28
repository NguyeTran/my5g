package sec

import "testing"

// AES-CMAC test vectors from RFC 4493 (section 4). Run: go test ./internal/sec -v
func TestCMACRFC4493(t *testing.T) {
	k := h("2b7e151628aed2a6abf7158809cf4f3c")
	check(t, "CMAC 0 bytes", CMAC(k, nil), "bb1d6929e95937287fa37d129b756746")
	check(t, "CMAC 16 bytes", CMAC(k, h("6bc1bee22e409f96e93d7e117393172a")), "070a16b46b4d4144f79bdd9dd04a287c")
	check(t, "CMAC 40 bytes", CMAC(k, h("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411")),
		"dfa66747de9ae63030ca32611497c827")
}
