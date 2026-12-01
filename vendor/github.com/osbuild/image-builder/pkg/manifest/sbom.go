package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/osbuild/image-builder/pkg/depsolvednf"
	"github.com/osbuild/image-builder/pkg/sbom"
	pb "github.com/protobom/protobom/pkg/sbom"
)

// SBOMKind identifies the kind of content an SBOM describes.
type SBOMKind string

const (
	// SBOMArtifact describes a selected artifact and its content pipelines.
	SBOMArtifact SBOMKind = "artifact"
	// SBOMBuildroot describes a build pipeline and its content pipelines.
	SBOMBuildroot SBOMKind = "buildroot"
)

// SBOMEntry is a generated document rooted at the named pipeline.
type SBOMEntry struct {
	Document *sbom.Document
	Kind     SBOMKind
	Pipeline string
}

// SBOM uses the serialized manifest and RPM depsolve results passed to Serialize
// to describe a selected export before the image is built. The artifact entry
// comes first and contains the export and its content pipelines, excluding build
// pipelines. Buildroot entries follow in pipeline name order, one per build
// pipeline used by the export, with its content pipelines. Shared pipelines are
// recorded only once, with the artifact document taking priority. Sysext
// exports are not supported.
func (m Manifest) SBOM(serialized OSBuildManifest, sets map[string]depsolvednf.DepsolveResult, creator sbom.Creator, image sbom.Image, export string) ([]SBOMEntry, error) {
	if export == "" {
		return nil, errors.New("SBOM export name is empty")
	}
	index := slices.IndexFunc(m.pipelines, func(p Pipeline) bool { return p.Name() == export })
	if index < 0 {
		return nil, fmt.Errorf("unknown SBOM export %q", export)
	}
	if isSysextPipeline(m.pipelines[index]) {
		return nil, fmt.Errorf("export %q: sysext SBOMs are not supported yet", export)
	}
	graph, err := m.sbomGraph(serialized, sets)
	if err != nil {
		return nil, err
	}

	if image.Version == "" {
		image.Version = m.ImageVersion
	}
	claimed := map[string]bool{}
	queued := map[string]bool{export: true}
	var queue []string
	enqueue := func(name string) {
		if !queued[name] {
			queued[name] = true
			queue = append(queue, name)
		}
	}
	generate := func(root string, identity sbom.Image) (*sbom.Document, error) {
		pipelines, err := graph.collectSBOMContent(root, claimed, enqueue)
		if err != nil {
			return nil, err
		}
		return sbom.Generate(sbom.Inputs{Creator: creator, Image: identity, Pipelines: pipelines})
	}
	artifact, err := generate(export, image)
	if err != nil {
		return nil, fmt.Errorf("artifact SBOM for %q: %w", export, err)
	}
	entries := []SBOMEntry{{
		Document: artifact,
		Kind:     SBOMArtifact,
		Pipeline: export,
	}}
	for i := 0; i < len(queue); i++ {
		name := queue[i]
		doc, err := generate(name, sbom.Image{
			Name:    image.Name + "-" + name,
			Purpose: pb.Purpose_OTHER,
		})
		if err != nil {
			return nil, fmt.Errorf("buildroot SBOM for %q: %w", name, err)
		}
		entries = append(entries, SBOMEntry{
			Document: doc,
			Kind:     SBOMBuildroot,
			Pipeline: name,
		})
	}
	slices.SortFunc(entries[1:], func(a, b SBOMEntry) int { return strings.Compare(a.Pipeline, b.Pipeline) })
	return entries, nil
}

func isSysextPipeline(p Pipeline) bool {
	switch p := p.(type) {
	case *SysextTree, *SysextPrep:
		return true
	case *Erofs:
		return isSysextPipeline(p.inputPipeline)
	default:
		return false
	}
}

func (g *sbomGraph) collectSBOMContent(root string, claimed map[string]bool, enqueueBuild func(string)) (map[string]sbom.Pipeline, error) {
	selected := map[string]sbom.Pipeline{}
	active := map[string]bool{}
	var visit func(string) error
	visit = func(name string) error {
		if active[name] {
			return fmt.Errorf("cycle at SBOM pipeline %q", name)
		}
		if claimed[name] {
			return nil
		}
		p, ok := g.pipelines[name]
		if !ok {
			return fmt.Errorf("unknown SBOM pipeline %q", name)
		}
		active[name] = true
		for _, dep := range p.BuildInputs {
			build, ok := g.pipelines[dep]
			if !ok {
				return fmt.Errorf("unknown SBOM pipeline %q", dep)
			}
			if build.Role == sbom.PipelineBuildroot {
				enqueueBuild(dep)
			}
		}

		var inputs []string
		for _, dep := range p.Inputs {
			if dep != root && g.pipelines[dep].Role == sbom.PipelineBuildroot {
				enqueueBuild(dep)
				continue
			}
			if err := visit(dep); err != nil {
				return err
			}
			if _, ok := selected[dep]; ok {
				inputs = append(inputs, dep)
			}
		}
		p.BuildInputs = nil
		p.Inputs = inputs
		delete(active, name)
		selected[name] = p
		claimed[name] = true
		return nil
	}
	if err := visit(root); err != nil {
		return nil, err
	}
	return selected, nil
}

type sbomGraph struct {
	pipelines map[string]sbom.Pipeline
}

// Join resolved RPM inventories to the pipeline references in the manifest.
// Stage options and source references are not pipeline edges.
func (m Manifest) sbomGraph(serialized OSBuildManifest, sets map[string]depsolvednf.DepsolveResult) (*sbomGraph, error) {
	var wire struct {
		Pipelines []struct {
			Name, Build string
			Stages      []struct {
				Inputs map[string]struct {
					Origin     string
					References json.RawMessage
				}
			}
		}
	}
	if err := json.Unmarshal(serialized, &wire); err != nil {
		return nil, err
	}
	g := &sbomGraph{pipelines: map[string]sbom.Pipeline{}}
	definitions := map[string]Pipeline{}
	for _, p := range m.pipelines {
		definitions[p.Name()] = p
	}
	installer := m.installerPipelines()
	for _, w := range wire.Pipelines {
		def := definitions[w.Name]
		if def == nil {
			return nil, fmt.Errorf("unknown serialized pipeline %q", w.Name)
		}
		result, solved := sets[w.Name]
		if !solved {
			chain, err := def.getPackageSetChain(m.Distro)
			if err != nil {
				return nil, fmt.Errorf("checking package set chain for %q: %w", w.Name, err)
			}
			if len(chain) != 0 {
				return nil, fmt.Errorf("missing depsolve result for pipeline %q", w.Name)
			}
		}
		p := sbom.Pipeline{
			Role:     sbom.PipelinePayload,
			Packages: result.Transactions.AllPackages(),
		}
		if _, ok := def.(Build); ok {
			p.Role = sbom.PipelineBuildroot
		} else if def.getExport() {
			p.Role = sbom.PipelineArtifact
		} else if installer[w.Name] {
			p.Role = sbom.PipelineInstaller
		}
		deps := map[string]bool{}
		for _, stage := range w.Stages {
			for _, input := range stage.Inputs {
				if input.Origin != "org.osbuild.pipeline" {
					continue
				}
				refs, err := pipelineReferences(input.References)
				if err != nil {
					return nil, fmt.Errorf("pipeline %q inputs: %w", w.Name, err)
				}
				for _, ref := range refs {
					deps[strings.TrimPrefix(ref, "name:")] = true
				}
			}
		}
		if w.Build != "" {
			p.BuildInputs = []string{strings.TrimPrefix(w.Build, "name:")}
		}
		p.Inputs = slices.Sorted(maps.Keys(deps))
		g.pipelines[w.Name] = p
	}
	return g, nil
}

func (m Manifest) installerPipelines() map[string]bool {
	installer := map[string]bool{}
	for _, p := range m.pipelines {
		switch p := p.(type) {
		case *AnacondaInstaller, *CoreOSInstaller, *ISORootfsImg:
			installer[p.Name()] = true
		case *AnacondaInstallerISOTree:
			installer[p.Name()] = true
			// Bootloaders are also used by non-installer ISO images.
			for _, bootloader := range p.bootloaders {
				if pipeline, ok := bootloader.(Pipeline); ok {
					installer[pipeline.Name()] = true
				}
			}
		case *CoreOSISOTree:
			installer[p.Name()] = true
			installer[p.bootTreePipeline.Name()] = true
		}
	}
	return installer
}

func pipelineReferences(raw json.RawMessage) ([]string, error) {
	var keyed map[string]json.RawMessage
	if bytes.HasPrefix(raw, []byte("{")) {
		if err := json.Unmarshal(raw, &keyed); err != nil {
			return nil, err
		}
		return slices.Sorted(maps.Keys(keyed)), nil
	}
	var list []json.RawMessage
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	var refs []string
	for _, item := range list {
		var ref string
		if bytes.HasPrefix(item, []byte("{")) {
			var entry struct{ ID string }
			if err := json.Unmarshal(item, &entry); err != nil {
				return nil, err
			}
			ref = entry.ID
		} else if err := json.Unmarshal(item, &ref); err != nil {
			return nil, err
		}
		if ref == "" {
			return nil, fmt.Errorf("empty pipeline reference")
		}
		refs = append(refs, ref)
	}
	return refs, nil
}
