package session

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"sync"

	"github.com/qoryai/forager/session/runtimes"
)

// maxSessionFiles is the most session files one launch reads, one per agent.
const maxSessionFiles = 256

// sessionFiles reads the session files of a launch while the runtime runs, for a runtime
// whose descriptor has sources.session_file, and passes each new line to handle as a
// record of [runtimes.SourceSessionFile]. It knows a file from a hook's input, and reads
// each file it knows on each hook, before the hook's record is mapped, on each tick of
// the transcript and once at the runtime's end. It reads only a file below resume.prefix
// that resume.subagent_path matches, opened and checked as the usage's reads are
// ([launchFiles.Open], [launchFile.Check]), from its length before the launch on. It
// reads no more of a file that became shorter, was replaced, is over [maxTranscript]
// bytes or has a line over [maxTranscriptLine] bytes: the calls there keep the ends that
// the hooks give. Its methods may be called from any goroutine, and do nothing on nil.
type sessionFiles struct {
	t       *transcript
	source  runtimes.SessionFile
	pattern *pathPattern
	handle  func(runtimes.Record)

	mu sync.Mutex
	// files is each file a hook's input had the path of, by its path below resume.prefix.
	files map[string]*sessionFile
}

// sessionFile is one session file: its state at the last read, the bytes read up to its
// last newline, whether the agent's turn ended, and whether the session reads no more of
// it.
type sessionFile struct {
	state runtimes.FileState
	read  int64
	idle  bool
	ended bool
}

func newSessionFiles(t *transcript, source runtimes.SessionFile, handle func(runtimes.Record)) *sessionFiles {
	pattern := newPathPattern(strings.TrimPrefix(t.resume.SubagentPath, t.resume.Prefix), "", t.slug, false)
	return &sessionFiles{t: t, source: source, pattern: pattern, handle: handle, files: map[string]*sessionFile{}}
}

// hook adds the file whose path rec, a hook's record, contains, and reads every file: the
// hook of a subagent's end contains the path of its parent's file.
func (s *sessionFiles) hook(rec runtimes.Record) {
	if s == nil || rec.Source != runtimes.SourceHooks {
		return
	}
	s.add(s.source.PathIn(rec.Record))
	s.read()
}

// add adds the file at path, unless it is one that no session file has or the limit is
// reached.
func (s *sessionFiles) add(path string) {
	rel, ok := strings.CutPrefix(path, s.t.resume.Prefix)
	if !ok || !s.pattern.matches(rel) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.files[rel] == nil && len(s.files) < maxSessionFiles {
		s.files[rel] = &sessionFile{}
	}
}

// read reads every file.
func (s *sessionFiles) read() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for rel, f := range s.files {
		s.readFile(rel, f)
	}
}

// readFile passes on the whole lines appended to f, at rel, since the last read, and
// reads a line without its newline again once the file has grown. A file that does not
// open is tried again at the next read. Call it with mu locked.
func (s *sessionFiles) readFile(rel string, f *sessionFile) {
	if f.ended {
		return
	}
	s.t.mu.Lock()
	opened, err := launchFiles{s.t}.Open(rel)
	before := s.t.bases[rel]
	s.t.mu.Unlock()
	if err != nil {
		return
	}
	defer opened.Close()
	file, state := opened.(*launchFile), opened.State()
	first := f.state == (runtimes.FileState{})
	if first {
		f.state = state
		if before.Dev == state.Dev && before.Ino == state.Ino && before.Size <= state.Size {
			f.read = before.Size
		}
	}
	if file.Check() != nil || state.Dev != f.state.Dev || state.Ino != f.state.Ino || state.Size < f.state.Size {
		f.ended = true
		return
	}
	if !first && state.Size == f.state.Size {
		return
	}
	b := make([]byte, state.Size-f.read)
	if _, err := io.ReadFull(io.NewSectionReader(file.f, f.read, state.Size-f.read), b); err != nil {
		return
	}
	f.state = state
	end := bytes.LastIndexByte(b, '\n') + 1
	f.read += int64(end)
	f.ended = len(b)-end > maxTranscriptLine
	for l := range bytes.SplitSeq(b[:end], []byte("\n")) {
		if len(l) > maxTranscriptLine {
			f.ended = true
			return
		}
		if len(l) > 0 {
			s.line(f, l)
		}
	}
}

// line passes one line on, unless the agent's turn ended before it: a command that the
// runtime stops at the turn's end did not fail.
func (s *sessionFiles) line(f *sessionFile, l []byte) {
	var record map[string]any
	if json.Unmarshal(l, &record) != nil || record == nil {
		return
	}
	ends, starts := s.source.Turn(record)
	if ends || starts {
		f.idle = ends
		return
	}
	if !f.idle {
		s.handle(runtimes.Record{Source: runtimes.SourceSessionFile, Record: record})
	}
}
