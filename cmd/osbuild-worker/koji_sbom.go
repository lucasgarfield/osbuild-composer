package main

import (
	"bytes"
	"fmt"
	"io"
	"slices"

	"github.com/osbuild/image-builder/pkg/sbom"
	"github.com/osbuild/osbuild-composer/internal/target"
	"github.com/osbuild/osbuild-composer/internal/worker"
	"github.com/osbuild/osbuild-composer/internal/worker/clienterrors"
)

func kojiSBOMDocs(docs []worker.ManifestSBOM, job worker.Job, depsolveIdx *int, pipelines *worker.PipelineNames) ([]worker.ManifestSBOM, *clienterrors.Error) {
	if len(docs) != 0 || depsolveIdx == nil {
		return docs, nil
	}
	// TODO (2026-12-01, lgarfiel): remove the depsolve fallback once all servers send manifest SBOMs.
	if *depsolveIdx < 0 || *depsolveIdx >= job.NDynamicArgs() {
		return nil, clienterrors.New(clienterrors.ErrorParsingDynamicArgs, "DepsolveDynArgsIdx is out of range of the number of dynamic job arguments", nil)
	}
	var result worker.DepsolveJobResult
	if err := job.DynamicArgs(*depsolveIdx, &result); err != nil {
		return nil, clienterrors.New(clienterrors.ErrorParsingDynamicArgs, "Error parsing DepsolveJobResult from dynamic args", err.Error())
	}
	for name, doc := range result.SbomDocs {
		var purpose string
		switch {
		case slices.Contains(pipelines.Build, name):
			purpose = "buildroot"
		case slices.Contains(pipelines.Payload, name):
			purpose = "image"
		default:
			continue
		}
		if doc.DocType != sbom.StandardTypeSpdx {
			return nil, clienterrors.New(clienterrors.ErrorInvalidConfig, fmt.Sprintf("Unsupported SBOM document type: %s", doc.DocType), nil)
		}
		docs = append(docs, worker.ManifestSBOM{Purpose: purpose, Pipeline: name, Document: doc.Document})
	}
	return docs, nil
}

func uploadKojiSBOMs(docs []worker.ManifestSBOM, image, directory string, upload func(io.Reader, string, string) (string, uint64, error)) ([]target.KojiOutputInfo, error) {
	var infos []target.KojiOutputInfo
	for _, d := range docs {
		name := d.Filename(image)
		hash, size, err := upload(bytes.NewReader(d.Document), directory, name)
		if err != nil {
			return nil, err
		}
		infos = append(infos, target.KojiOutputInfo{
			Filename:     name,
			ChecksumType: target.ChecksumTypeMD5,
			Checksum:     hash,
			Size:         size,
		})
	}
	return infos, nil
}
