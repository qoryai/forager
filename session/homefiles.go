package session

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/qoryai/forager/accesskey"
	"github.com/qoryai/forager/session/runtimes"
	"github.com/qoryai/forager/wall"
)

// writeHomeFiles writes each of files, the runtime's files below its home or in a system
// folder, from the file at its place inside, and returns them as the wall binds them.
// The file is the image's, which the enclosure reads, or, for an absolute place in one
// of mounts that is read-only and has a Target, that mount's. A file below the value of a home variable, read from env, the
// launch's environment, gets that value, which must be an absolute path as for a
// resume's home_var. nest is the launch's SessionSpec.Docker.
func writeHomeFiles(ctx context.Context, enclosure wall.Enclosure, env []string, nest bool, mounts []wall.Mount, files []runtimes.HomeFile) ([]wall.HomeFile, error) {
	if len(files) == 0 {
		return nil, nil
	}
	reader, ok := enclosure.(wall.HomeFileReader)
	if !ok {
		return nil, errors.New("Use a wall that reads the image's files for this runtime.\nThe session adds its hooks to the image's hook file.")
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
		var base []byte
		var err error
		if m := mountWith(mounts, f.Under); m != nil {
			bound.In = path.Clean(m.Target)
			base, err = mountFile(*m, f.Under)
		} else {
			base, err = reader.ReadHomeFile(ctx, env, bound)
		}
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

// mountWith is the read-only one of mounts whose Target is a folder that at, an absolute
// path, lies in; nil for none, and for a path below a home.
func mountWith(mounts []wall.Mount, at string) *wall.Mount {
	i := slices.IndexFunc(mounts, func(m wall.Mount) bool {
		return m.ReadOnly && m.Target != "" && strings.HasPrefix(at, strings.TrimSuffix(path.Clean(m.Target), "/")+"/")
	})
	if i < 0 {
		return nil
	}
	return &mounts[i]
}

// maxHookFile is the most bytes of a mount's file that the session merges: 16 MiB, the
// most the wall reads of an image's.
const maxHookFile = 16 << 20

// mountFile reads the file that m has at the path at inside. It follows no symbolic link
// below m.Path, since a link leads to another file inside than here. A place with no
// regular file is an error: a bind over a read-only mount needs a file there.
func mountFile(m wall.Mount, at string) ([]byte, error) {
	rel := strings.TrimPrefix(at, strings.TrimSuffix(path.Clean(m.Target), "/")+"/")
	refused := fmt.Errorf("Put a regular file of at most 16 MiB at %s in %s, with no symbolic link on the way.\nThe run mounts that folder at %s, and the session adds its hooks to the file.",
		accesskey.ShownValue(rel, true), accesskey.ShownValue(m.Path, true), accesskey.ShownValue(m.Target, true))
	fd, err := openBeneath(m.Path, strings.Split(rel, "/"))
	if err != nil {
		if err = beneathError(err); errors.Is(err, os.ErrNotExist) || errors.Is(err, errBeneathLinked) {
			return nil, refused
		}
		return nil, fmt.Errorf("Make %s in %s readable for this user: %w", accesskey.ShownValue(rel, true), accesskey.ShownValue(m.Path, true), err)
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size > maxHookFile {
		return nil, refused
	}
	return io.ReadAll(f)
}
