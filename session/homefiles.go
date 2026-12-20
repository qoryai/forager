package session

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/wall"
)

// writeHomeFiles writes each of files, the runtime's files below its home, from the
// image's file at its place inside, which the enclosure reads, and returns them as the
// wall binds them. A file below the value of a home variable, read from env, the
// launch's environment, gets that value, which must be an absolute path as for a
// resume's home_var. nest is the launch's SessionSpec.Docker.
func writeHomeFiles(ctx context.Context, enclosure wall.Enclosure, env []string, nest bool, files []runtimes.HomeFile) ([]wall.HomeFile, error) {
	if len(files) == 0 {
		return nil, nil
	}
	reader, ok := enclosure.(wall.HomeFileReader)
	if !ok {
		return nil, errors.New("Use a wall that reads the image's files for this runtime.\nThe session adds its hooks to the image's hook file below the runtime's home.")
	}
	var out []wall.HomeFile
	for _, f := range files {
		under := f.Under
		if f.HomeVar != "" {
			value, set := lookupEnv(env, f.HomeVar)
			if cause := homeFault(f.HomeVar, value, set); cause != "" {
				return nil, fmt.Errorf("Set %s to an absolute path in the launch's environment. The runtime reads its hook file below it, and %s.", f.HomeVar, cause)
			}
			under = strings.TrimSuffix(value, "/") + "/" + f.Under
		}
		bound := wall.HomeFile{Path: f.Path, Under: under, Nest: nest}
		base, err := reader.ReadHomeFile(ctx, env, bound)
		if err != nil {
			return nil, err
		}
		if err := f.Write(base); err != nil {
			return nil, err
		}
		out = append(out, bound)
	}
	return out, nil
}
