package main

import (
	"encoding/json"
	"io"
	"testing"

	"github.com/osbuild/image-builder/pkg/sbom"
	"github.com/osbuild/osbuild-composer/internal/target"
	"github.com/osbuild/osbuild-composer/internal/worker"
	"github.com/stretchr/testify/require"
)

type depsolveSBOMJob struct {
	worker.Job
	result []byte
}

func (j depsolveSBOMJob) NDynamicArgs() int                 { return 1 }
func (j depsolveSBOMJob) DynamicArgs(i int, args any) error { return json.Unmarshal(j.result, args) }

func TestKojiSBOMUploads(t *testing.T) {
	legacy, err := json.Marshal(worker.DepsolveJobResult{SbomDocs: map[string]worker.SbomDoc{
		"os": {
			DocType:  sbom.StandardTypeSpdx,
			Document: json.RawMessage(`"old"`),
		},
	}})
	require.NoError(t, err)
	for _, tc := range []struct {
		name string
		docs []worker.ManifestSBOM
		want map[string]string
	}{
		{
			name: "manifest takes precedence",
			docs: []worker.ManifestSBOM{
				{
					Purpose:  "image",
					Pipeline: "qcow2",
					Document: json.RawMessage(`"artifact"`),
				},
				{
					Purpose:  "buildroot",
					Pipeline: "build",
					Document: json.RawMessage(`"buildroot"`),
				},
			},
			want: map[string]string{
				"fedora.image-qcow2.spdx.json":     `"artifact"`,
				"fedora.buildroot-build.spdx.json": `"buildroot"`,
			},
		},
		{
			name: "old server",
			want: map[string]string{"fedora.image-os.spdx.json": `"old"`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			idx := 0
			docs, jobErr := kojiSBOMDocs(tc.docs, depsolveSBOMJob{result: legacy}, &idx, &worker.PipelineNames{Payload: []string{"os"}})
			require.Nil(t, jobErr)
			uploads := map[string]string{}
			infos, err := uploadKojiSBOMs(docs, "fedora", "dir", func(r io.Reader, dir, name string) (string, uint64, error) {
				require.Equal(t, "dir", dir)
				data, err := io.ReadAll(r)
				require.NoError(t, err)
				uploads[name] = string(data)
				return "hash-" + name, uint64(len(data)), nil
			})
			require.NoError(t, err)
			require.Equal(t, tc.want, uploads)
			require.Len(t, infos, len(tc.want))
			for _, info := range infos {
				require.Equal(t, target.ChecksumTypeMD5, info.ChecksumType)
				require.Equal(t, "hash-"+info.Filename, info.Checksum)
				require.Equal(t, uint64(len(tc.want[info.Filename])), info.Size)
			}
		})
	}
}
