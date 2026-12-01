package v2

import (
	"testing"

	"github.com/osbuild/blueprint/pkg/blueprint"
	"github.com/osbuild/image-builder/pkg/distro"
	"github.com/osbuild/image-builder/pkg/distrofactory"
	"github.com/osbuild/image-builder/pkg/manifestgen/manifestmock"
	"github.com/osbuild/image-builder/pkg/rpmmd"
	"github.com/stretchr/testify/require"
)

func TestFedoraQCOW2ManifestSBOMs(t *testing.T) {
	d := distrofactory.NewDefault().GetDistro("fedora-44")
	require.NotNil(t, d)
	arch, err := d.GetArch("x86_64")
	require.NoError(t, err)
	it, err := arch.GetImageType("qcow2")
	require.NoError(t, err)
	repo := rpmmd.RepoConfig{
		Id:       "fedora",
		BaseURLs: []string{"https://repo.example.org/fedora"},
	}
	source, _, err := it.Manifest(&blueprint.Blueprint{}, distro.ImageOptions{}, []rpmmd.RepoConfig{repo}, nil)
	require.NoError(t, err)
	chains, err := source.GetPackageSetChains()
	require.NoError(t, err)
	sets, err := manifestmock.Depsolve(chains, arch.Name(), nil)
	require.NoError(t, err)
	serialized, err := source.Serialize(sets, nil, nil, nil, nil)
	require.NoError(t, err)
	docs, err := manifestSBOMs(source, serialized, sets, it)
	require.NoError(t, err)
	require.Len(t, docs, 2)
	for i, tc := range []struct {
		filename string
	}{
		{
			filename: "fedora.qcow2.image-qcow2.spdx.json",
		},
		{
			filename: "fedora.qcow2.buildroot-build.spdx.json",
		},
	} {
		require.Equal(t, tc.filename, docs[i].Filename("fedora.qcow2"))
	}
}
