package codewire

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"strings"
)

// FileRemoveOptions configures [SandboxFiles.Remove].
type FileRemoveOptions struct {
	// Recursive removes directories recursively when nil or true, or removes
	// only non-directory targets/empty dirs when explicitly false.
	Recursive *bool
	// Force succeeds when path does not exist when nil or true.
	Force *bool
}

// SandboxFiles provides high-level file operations on a [Sandbox].
type SandboxFiles struct {
	env      *Environment
	commands *SandboxCommands
}

// Read downloads path and decodes it as UTF-8 text.
func (f *SandboxFiles) Read(ctx context.Context, path string) (string, error) {
	data, err := f.ReadBytes(ctx, path)
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ReadBytes downloads path and returns its raw bytes.
func (f *SandboxFiles) ReadBytes(ctx context.Context, path string) ([]byte, error) {
	if err := validateNonEmptyPath(path, "path"); err != nil {
		return nil, err
	}
	reader, err := f.env.Files.Download(ctx, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = reader.Close() }()
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	return data, nil
}

// Write writes data to path, creating missing parent directories. Payloads up
// to 16 MiB use atomic WriteFiles; larger payloads stream through UploadFile.
func (f *SandboxFiles) Write(ctx context.Context, path string, data []byte) error {
	if err := validateNonEmptyPath(path, "path"); err != nil {
		return err
	}
	if len(data) <= sandboxWriteManyLimitBytes {
		_, err := f.env.Files.WriteMany(ctx, []FileWrite{{Path: path, Content: data}})
		return err
	}
	return f.env.Files.Upload(ctx, bytes.NewReader(data), path)
}

// WriteString writes UTF-8 text to path, creating missing parent directories.
func (f *SandboxFiles) WriteString(ctx context.Context, path, content string) error {
	return f.Write(ctx, path, []byte(content))
}

// WriteMany writes multiple files atomically in one WriteFiles request.
func (f *SandboxFiles) WriteMany(ctx context.Context, files []FileWrite) ([]WrittenFile, error) {
	for _, file := range files {
		if err := validateNonEmptyPath(file.Path, "path"); err != nil {
			return nil, err
		}
	}
	return f.env.Files.WriteMany(ctx, files)
}

// List returns entries in dirPath (or the workspace root when dirPath is empty).
func (f *SandboxFiles) List(ctx context.Context, dirPath string) ([]FileEntry, error) {
	var ptr *string
	if dirPath != "" {
		ptr = &dirPath
	}
	return f.env.Files.List(ctx, ptr)
}

// Stat returns metadata for path without following a final symlink.
func (f *SandboxFiles) Stat(ctx context.Context, path string) (FileEntry, error) {
	if err := validateNonEmptyPath(path, "path"); err != nil {
		return FileEntry{}, err
	}
	return f.env.Files.Stat(ctx, path)
}

// Exists returns true when path exists and false only on FILE_NOT_FOUND (404).
func (f *SandboxFiles) Exists(ctx context.Context, path string) (bool, error) {
	if err := validateNonEmptyPath(path, "path"); err != nil {
		return false, err
	}
	return f.env.Files.Exists(ctx, path)
}

// Remove deletes a file, symlink, or directory via FileService.Remove.
// Defaults to recursive and force removal.
func (f *SandboxFiles) Remove(ctx context.Context, path string, opts *FileRemoveOptions) error {
	if err := validateNonEmptyPath(path, "path"); err != nil {
		return err
	}
	recursive := true
	force := true
	if opts != nil {
		if opts.Recursive != nil {
			recursive = *opts.Recursive
		}
		if opts.Force != nil {
			force = *opts.Force
		}
	}
	return f.env.Files.Remove(ctx, path, &RemoveOptions{
		Recursive: recursive,
		Force:     force,
	})
}

// Rename moves or renames a file or directory (`mv -- <oldPath> <newPath>`).
func (f *SandboxFiles) Rename(ctx context.Context, oldPath, newPath string) error {
	if err := validateNonEmptyPath(oldPath, "oldPath"); err != nil {
		return err
	}
	if err := validateNonEmptyPath(newPath, "newPath"); err != nil {
		return err
	}
	_, err := f.commands.RunArgs(ctx, []string{"mv", "--", oldPath, newPath}, &CommandRunOptions{Check: true})
	return err
}

// MakeDir creates path and any missing parent directories via FileService.Mkdir.
func (f *SandboxFiles) MakeDir(ctx context.Context, path string) error {
	if err := validateNonEmptyPath(path, "path"); err != nil {
		return err
	}
	_, err := f.env.Files.Mkdir(ctx, path, nil)
	return err
}

func validateNonEmptyPath(path, field string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("codewire: %s must be a non-empty string", field)
	}
	return nil
}
