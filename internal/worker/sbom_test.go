package worker

import "testing"

func TestManifestSBOMFilename(t *testing.T) {
	for _, tc := range []struct {
		purpose  string
		pipeline string
		want     string
	}{
		{
			purpose:  "image",
			pipeline: "qcow2",
			want:     "fedora.image-qcow2.spdx.json",
		},
		{
			purpose:  "buildroot",
			pipeline: "build",
			want:     "fedora.buildroot-build.spdx.json",
		},
	} {
		doc := ManifestSBOM{
			Purpose:  tc.purpose,
			Pipeline: tc.pipeline,
		}
		if got := doc.Filename("fedora"); got != tc.want {
			t.Errorf("filename = %q, want %q", got, tc.want)
		}
	}
}
