// *******************************************************************
// src/bird/conn.go
//
// Copyright (C) 2024 iEdon
// Copyright (C) 2026 Luochancy
//
// This file is part of a project derived from peerapi-agent.
// Modified by Luochancy on 2026-06.
//
// Licensed under the GNU General Public License v3.0.
// See the LICENSE file in the project root for details.
// *******************************************************************

package bird

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const birdControlTimeout = 5 * time.Second

// BirdConn represents a connection to the BIRD routing daemon
type BirdConn struct {
	conn net.Conn
}

// Read reads output from the BIRD socket, removes preceding status numbers,
// and writes the result to the output buffer.
func (b *BirdConn) Read(outputBuffer io.Writer) error {
	_, err := b.ReadWithStatus(outputBuffer)
	return err
}

// ReadWithStatus reads output from the BIRD socket and returns the terminal 4-digit BIRD status code.
func (b *BirdConn) ReadWithStatus(outputBuffer io.Writer) (int, error) {
	if b == nil || b.conn == nil {
		return 0, fmt.Errorf("bird connection is nil")
	}

	if err := b.conn.SetReadDeadline(time.Now().Add(birdControlTimeout)); err != nil {
		return 0, fmt.Errorf("failed to set bird read deadline: %w", err)
	}
	defer b.conn.SetReadDeadline(time.Time{})

	const (
		StatusSize  = 4
		NewlineChar = '\n'
	)
	reader := bufio.NewReader(b.conn)

	for {
		line, err := reader.ReadBytes(NewlineChar)
		if err != nil {
			return 0, fmt.Errorf("failed to read bird control socket: %w", err)
		}

		lineLen := len(line)

		// Check if the line starts with a status number
		if lineLen > StatusSize && isNumeric(line[0]) && isNumeric(line[1]) && isNumeric(line[2]) && isNumeric(line[3]) {
			// Ensure there's content after the status number
			if outputBuffer != nil && lineLen > StatusSize+1 {
				outputBuffer.Write(line[StatusSize+1:])
			}
			// Status indicates no more lines could be read
			if line[StatusSize] != '-' && (line[0] == '0' || line[0] == '8' || line[0] == '9') {
				code, _ := strconv.Atoi(string(line[:StatusSize]))
				return code, nil
			}
		} else if outputBuffer != nil && lineLen > 1 {
			// Removes starting space and output
			outputBuffer.Write(line[1:])
		}
	}
}

// Write writes a command string to the BIRD socket with a newline appended.
func (b *BirdConn) Write(s string) error {
	if b == nil {
		return fmt.Errorf("BirdConn is nil")
	}
	if b.conn == nil {
		return fmt.Errorf("connection is nil")
	}
	// Defense in depth: reject control characters that could inject extra BIRD commands or desync framing
	if strings.ContainsAny(s, "\r\n\x00") {
		return fmt.Errorf("invalid control characters in BIRD command")
	}
	if err := b.conn.SetWriteDeadline(time.Now().Add(birdControlTimeout)); err != nil {
		return fmt.Errorf("failed to set bird write deadline: %w", err)
	}
	defer b.conn.SetWriteDeadline(time.Time{})
	if _, err := b.conn.Write([]byte(s + "\n")); err != nil {
		return fmt.Errorf("failed to write command: %w", err)
	}
	return nil
}

// Close closes the BIRD socket connection.
func (b *BirdConn) Close() error {
	if b.conn == nil {
		return nil
	}
	if err := b.conn.Close(); err != nil {
		return fmt.Errorf("failed to close bird socket: %w", err)
	}
	b.conn = nil
	return nil
}

// Restrict sends the "restrict" command to the BIRD socket and checks for confirmation.
func (b *BirdConn) Restrict() (bool, error) {
	if b == nil || b.conn == nil {
		return false, fmt.Errorf("bird connection is nil")
	}
	if err := b.conn.SetDeadline(time.Now().Add(birdControlTimeout)); err != nil {
		return false, fmt.Errorf("failed to set bird control socket deadline: %w", err)
	}
	defer b.conn.SetDeadline(time.Time{})

	if err := b.Write("restrict"); err != nil {
		return false, fmt.Errorf("failed to send restrict command: %w", err)
	}

	var reply bytes.Buffer
	if err := b.Read(&reply); err != nil {
		return false, err
	}

	return strings.Contains(reply.String(), "Access restricted"), nil
}

// isNumeric checks if a byte represents a numeric character.
func isNumeric(b byte) bool {
	return b >= byte('0') && b <= byte('9')
}

// Open establishes a connection to the BIRD socket and removes banner/startup messages.
func NewBirdConnection(unixPath string) (*BirdConn, error) {
	conn, err := net.DialTimeout("unix", unixPath, birdControlTimeout)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to bird socket: %w", err)
	}

	birdConn := &BirdConn{conn: conn}

	// Remove banner/startup messages by reading the first line
	if err := conn.SetDeadline(time.Now().Add(birdControlTimeout)); err != nil {
		birdConn.Close()
		return nil, fmt.Errorf("failed to set bird control socket deadline: %w", err)
	}
	if err := birdConn.Read(nil); err != nil {
		birdConn.Close()
		return nil, fmt.Errorf("failed to read bird startup banner: %w", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		birdConn.Close()
		return nil, fmt.Errorf("failed to clear bird control socket deadline: %w", err)
	}

	return birdConn, nil
}
