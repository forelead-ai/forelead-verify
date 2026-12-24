package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/forelead-ai/forelead-verify/internal/auditexport"
)

func TestOlderBundlesStayByteForByteTheSame(t *testing.T) {
	dir := exampleFiles(t)
	request := exampleHash("made-up publish request")
	v2 := exampleChangeOf(t, map[string]any{"source": "offrunner", "checkpointRequestHash": request}, map[string]any{"reviewSource": "offrunner", "reviewBasis": "statement:11", "checkpointRequestHash": request})
	v2.Format, v2.Change.Checked.CheckpointRequestHash = auditexport.ChangeFormatV2, request
	v2.Change.ReviewBasis = &auditexport.ReviewBasis{Source: "offrunner", Kind: auditexport.BasisStatement, StatementSequence: 11, CheckpointRequestHash: request}
	for name, c := range map[string]struct {
		payload      auditexport.ChangePayload
		file, report string
	}{
		"forelead-change-bundle-v1": {exampleChange(t), "7f33778b891879954b5382509be0f794134e3fe0cb2978fcd722fe73ad528277", "6dca1ddd68ccc8b1f20edb552d4e59fec9a5619dd97ee28ecf0890fe6f0fbd38"},
		"forelead-change-bundle-v2": {v2, "09964421621628b08e79515d72b726e44d49ea4144531bc810fc1ce296fbea46", "85532874a4fdbea32b69817f0cc4f26ac3819339cab35eef2677dfcaf1e079de"},
	} {
		file := sealed(t, c.payload, nil)
		path := filepath.Join(dir, name+".json")
		if err := os.WriteFile(path, file, 0o600); err != nil {
			t.Fatal(err)
		}
		code, out := runTool(t, append(changeArgs(dir), path)...)
		if code != 0 || !strings.Contains(out, "a "+name+" file for workspace") {
			t.Fatalf("%s: exit %d\n%s", name, code, out)
		}
		if got := exampleHash(string(file)); got != c.file {
			t.Errorf("%s: the file changed, its hash is now %s", name, got)
		}
		if got := exampleHash(out); got != c.report {
			t.Errorf("%s: what the checker says changed, its hash is now %s", name, got)
		}
	}
}
