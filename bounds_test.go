package script

import (
	"encoding/binary"
	"encoding/hex"
	"testing"
)

func buildMetaContractTail(prefixLen int, protoType uint32, trailer []byte) []byte {
	script := make([]byte, prefixLen+4+len("metacontract")+len(trailer))
	off := prefixLen
	binary.LittleEndian.PutUint32(script[off:off+4], protoType)
	off += 4
	copy(script[off:], "metacontract")
	off += len("metacontract")
	copy(script[off:], trailer)
	return script
}

func TestDecodeMvcTxoMalformedScriptsNoPanic(t *testing.T) {
	// Exact on-chain scripts from MVC mainnet block 202170 that triggered
	// "panic: runtime error: index out of range [-17]" in decodeMvcFT:
	//   tx 8df87f51bccc0778510badc22e83e038de06d5fe4a137615eb09cc9387c2d49b vout 0 (156 bytes)
	//   tx add1d61709e631dfee0d252ba72dec2b34f3e357418fc881131d5ce148f56788 vout 0 (157 bytes)
	block202170Tx1, err := hex.DecodeString("754c9700000000000000000000000000000000000000000000004d4254430000000000000000000000000000000008eec20ec7e828d01208fcad4b6c86f62c2c60e83c102700000000000056a9a8b1df3d4e0bed989123634c406f6c12da882a1fd5a8431b3c7d0aeccb2c1378637b78fb2be4410734fc6480ba48cb7d75dd0000000001000000010000006d657461636f6e7472616374a700007551")
	if err != nil {
		t.Fatalf("decode block202170Tx1: %v", err)
	}
	block202170Tx2, err := hex.DecodeString("75754c9700000000000000000000000000000000000000000000004d4254430000000000000000000000000000000008eec20ec7e828d01208fcad4b6c86f62c2c60e83c102700000000000056a9a8b1df3d4e0bed989123634c406f6c12da882a1fd5a8431b3c7d0aeccb2c1378637b78fb2be4410734fc6480ba48cb7d75dd0000000001000000010000006d657461636f6e7472616374a700007551")
	if err != nil {
		t.Fatalf("decode block202170Tx2: %v", err)
	}

	makeUniqueWithCustomSize := func(scriptLen int, customSize uint32) []byte {
		s := make([]byte, scriptLen)
		if scriptLen >= 65 {
			binary.LittleEndian.PutUint32(s[scriptLen-65:scriptLen-61], customSize)
		}
		if scriptLen >= 21 {
			binary.LittleEndian.PutUint32(s[scriptLen-21:scriptLen-17], CodeType_UNIQUE)
		}
		if scriptLen >= 17 {
			copy(s[scriptLen-17:scriptLen-5], "metacontract")
		}
		return s
	}

	flagOnly17 := append([]byte("metacontract"), 0x00, 0x00, 0x00, 0x00, 0xff)
	flagPlus3 := append([]byte{0x01, 0x02, 0x03}, flagOnly17...)
	trailer := []byte{0xa7, 0x00, 0x00, 0x00, 0xff}

	cases := []struct {
		name   string
		script []byte
	}{
		{name: "nil", script: nil},
		{name: "empty", script: []byte{}},
		{name: "block202170_tx1_156B", script: block202170Tx1},
		{name: "block202170_tx2_157B", script: block202170Tx2},
		{name: "flag_only_17B", script: flagOnly17},
		{name: "flag_plus_3_20B", script: flagPlus3},
		{name: "ft_21B", script: buildMetaContractTail(0, CodeType_FT, trailer)},
		{name: "ft_172B", script: buildMetaContractTail(172-21, CodeType_FT, trailer)},
		{name: "ft_173B_invalid_opreturn", script: buildMetaContractTail(173-21, CodeType_FT, trailer)},
		{name: "nft_21B", script: buildMetaContractTail(0, CodeType_NFT, trailer)},
		{name: "nft_155B", script: buildMetaContractTail(155-21, CodeType_NFT, trailer)},
		{name: "nft_156B_invalid_opreturn", script: buildMetaContractTail(156-21, CodeType_NFT, trailer)},
		{name: "nft_sell_21B", script: buildMetaContractTail(0, CodeType_NFT_SELL, trailer)},
		{name: "nft_sell_123B", script: buildMetaContractTail(123-21, CodeType_NFT_SELL, trailer)},
		{name: "nft_sell_124B_invalid_opreturn", script: buildMetaContractTail(124-21, CodeType_NFT_SELL, trailer)},
		{name: "unique_21B", script: buildMetaContractTail(0, CodeType_UNIQUE, trailer)},
		{name: "unique_64B", script: buildMetaContractTail(64-21, CodeType_UNIQUE, trailer)},
		{name: "unique_65B_zero_custom", script: makeUniqueWithCustomSize(65, 0)},
		{name: "unique_66B_zero_custom", script: makeUniqueWithCustomSize(66, 0)},
		{name: "unique_66B_custom_1", script: makeUniqueWithCustomSize(66, 1)},
		{name: "unique_80B_custom_uint32_max", script: makeUniqueWithCustomSize(80, 0xffffffff)},
		{name: "unique_80B_custom_high_bit", script: makeUniqueWithCustomSize(80, 0x80000000)},
		{name: "unique_100B_custom_34", script: makeUniqueWithCustomSize(100, 34)},
		{name: "unique_100B_custom_35", script: makeUniqueWithCustomSize(100, 35)},
		{name: "unknown_proto_type", script: buildMetaContractTail(10, 999999, trailer)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			txo := &TxoData{}
			if DecodeMvcTxo(tc.script, txo) {
				t.Fatalf("DecodeMvcTxo(%s) = true, want false", tc.name)
			}
			// Nil txo must also never panic.
			if DecodeMvcTxo(tc.script, nil) {
				t.Fatalf("DecodeMvcTxo(%s, nil) = true, want false", tc.name)
			}
		})
	}
}

func TestDecodeMvcTxoAllProtoTypesLengthSweep(t *testing.T) {
	protoTypes := []uint32{
		CodeType_NONE,
		CodeType_FT,
		CodeType_UNIQUE,
		CodeType_NFT,
		CodeType_NFT_SELL,
		999999,
	}
	trailer := []byte{0xa7, 0x00, 0x00, 0x00, 0xff}
	for _, pt := range protoTypes {
		for prefixLen := 0; prefixLen <= 220; prefixLen++ {
			script := buildMetaContractTail(prefixLen, pt, trailer)
			txo := &TxoData{}
			_ = DecodeMvcTxo(script, txo)
		}
	}
}

func TestExtractPkScriptForTxoShortInputsNoPanic(t *testing.T) {
	p2pkhType := []byte{OP_DUP, OP_HASH160, OP_DATA_20, OP_EQUALVERIFY, OP_CHECKSIG}
	p2shType := []byte{OP_HASH160, OP_DATA_20, OP_EQUAL}
	p2pkType := []byte{33, OP_CHECKSIG}

	for _, tc := range []struct {
		name       string
		pkScript   []byte
		scriptType []byte
	}{
		{"short_p2pkh", []byte{OP_DUP, OP_HASH160, OP_DATA_20}, p2pkhType},
		{"short_p2sh", []byte{OP_HASH160, OP_DATA_20}, p2shType},
		{"short_p2pk", []byte{33}, p2pkType},
		{"short_opreturn_flag", []byte{OP_RETURN, 0x01}, []byte{OP_RETURN}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			txo := ExtractPkScriptForTxo(tc.pkScript, tc.scriptType)
			if txo == nil {
				t.Fatalf("ExtractPkScriptForTxo returned nil")
			}
		})
	}
}

func TestScriptHelpersOverflowNoPanic(t *testing.T) {
	// stateLen = 0xffffffff previously overflowed uint32 in (1 + stateLen + 4 + 1) == 5.
	overflowState := []byte{OP_RETURN, 0x00, 0xff, 0xff, 0xff, 0xff, 0x00}
	if pc, ok := GetLockingScriptStatePosition(overflowState); ok || pc != 0 {
		t.Fatalf("GetLockingScriptStatePosition(overflow) = (%d, %v), want (0, false)", pc, ok)
	}

	// Truncated OP_PUSHDATA4 and 0xffffffff push length must not panic.
	for _, s := range [][]byte{
		{OP_PUSHDATA1},
		{OP_PUSHDATA2, 0x01},
		{OP_PUSHDATA4, 0xff, 0xff, 0xff},
		{OP_PUSHDATA4, 0xff, 0xff, 0xff, 0xff, OP_DROP},
	} {
		if pc, ok := GetLockingScriptPushDropPosition(s); ok || pc != 0 {
			t.Fatalf("GetLockingScriptPushDropPosition(%x) = (%d, %v), want (0, false)", s, pc, ok)
		}
	}
}
