package ufwhandler

import (
	"context"

	"github.com/docker/docker/api/types/events"
)

// EventSource is the Docker event API used by Watch.
type EventSource interface {
	Events(context.Context, events.ListOptions) (<-chan events.Message, <-chan error)
}
