package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const dockerSocketPath = "/var/run/docker.sock"

var errDockerNotFound = errors.New("docker resource not found")

type dockerEngine interface {
	Pull(context.Context, string) error
	Load(context.Context, string) error
	VerifyImage(context.Context, string, string) error
	InspectContainer(context.Context, string) (containerSpec, error)
	StopContainer(context.Context, string) error
	RenameContainer(context.Context, string, string) error
	CreateContainer(context.Context, string, createContainerRequest) error
	StartContainer(context.Context, string) error
	RemoveContainer(context.Context, string) error
}

type containerSpec struct {
	ID              string         `json:"Id"`
	Name            string         `json:"Name"`
	State           containerState `json:"State"`
	Config          map[string]any `json:"Config"`
	HostConfig      map[string]any `json:"HostConfig"`
	NetworkSettings struct {
		Networks map[string]networkEndpoint `json:"Networks"`
	} `json:"NetworkSettings"`
}

type containerState struct {
	Running bool `json:"Running"`
}

type networkEndpoint struct {
	Aliases    []string          `json:"Aliases,omitempty"`
	Links      []string          `json:"Links,omitempty"`
	DriverOpts map[string]string `json:"DriverOpts,omitempty"`
	IPAMConfig any               `json:"IPAMConfig,omitempty"`
	GwPriority int               `json:"GwPriority,omitempty"`
	MacAddress string            `json:"MacAddress,omitempty"`
}

type createContainerRequest struct {
	Config           map[string]any `json:",inline"`
	HostConfig       map[string]any
	NetworkingConfig networkingConfig `json:",omitempty"`
}

type networkingConfig struct {
	EndpointsConfig map[string]networkEndpoint `json:"EndpointsConfig,omitempty"`
}

func networkingFrom(spec containerSpec) networkingConfig {
	return networkingConfig{EndpointsConfig: spec.NetworkSettings.Networks}
}

// MarshalJSON emits Docker's container-create shape while retaining every
// original Config field (Env, Entrypoint, Cmd, Labels, ExposedPorts, etc.).
func (r createContainerRequest) MarshalJSON() ([]byte, error) {
	body := make(map[string]any, len(r.Config)+2)
	for key, value := range r.Config {
		body[key] = value
	}
	body["HostConfig"] = r.HostConfig
	if len(r.NetworkingConfig.EndpointsConfig) > 0 {
		body["NetworkingConfig"] = r.NetworkingConfig
	}
	return json.Marshal(body)
}

type dockerAPI struct {
	client *http.Client
}

func newDockerAPI() *dockerAPI {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", dockerSocketPath)
		},
	}
	return &dockerAPI{client: &http.Client{Transport: transport}}
}

func (d *dockerAPI) Pull(ctx context.Context, reference string) error {
	response, err := d.request(ctx, http.MethodPost, "/images/create?fromImage="+url.QueryEscape(reference), nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode/100 != 2 {
		return dockerResponseError(response)
	}
	scanner := bufio.NewScanner(response.Body)
	scanner.Buffer(make([]byte, 4096), 256<<10)
	for scanner.Scan() {
		var progress struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(scanner.Bytes(), &progress) == nil && progress.Error != "" {
			return errors.New("registry rejected signed image pull")
		}
	}
	return scanner.Err()
}

func (d *dockerAPI) Load(ctx context.Context, path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://docker/images/load?quiet=1", file)
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/x-tar")
	response, err := d.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return dockerResponseError(response)
	}
	_, err = io.Copy(io.Discard, io.LimitReader(response.Body, 4<<20))
	return err
}

func (d *dockerAPI) VerifyImage(ctx context.Context, reference, digest string) error {
	response, err := d.request(ctx, http.MethodGet, "/images/"+url.PathEscape(reference)+"/json", nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return dockerResponseError(response)
	}
	var image struct {
		RepoDigests []string `json:"RepoDigests"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&image); err != nil {
		return err
	}
	for _, candidate := range image.RepoDigests {
		if candidate == reference && strings.HasSuffix(candidate, "@"+digest) {
			return nil
		}
	}
	return errors.New("local image does not match signed digest")
}

func (d *dockerAPI) InspectContainer(ctx context.Context, name string) (containerSpec, error) {
	var spec containerSpec
	response, err := d.request(ctx, http.MethodGet, "/containers/"+url.PathEscape(name)+"/json", nil)
	if err != nil {
		return spec, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return spec, dockerResponseError(response)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 8<<20)).Decode(&spec); err != nil {
		return spec, err
	}
	if spec.Config == nil || spec.HostConfig == nil {
		return spec, errors.New("container configuration is incomplete")
	}
	return spec, nil
}

func (d *dockerAPI) StopContainer(ctx context.Context, name string) error {
	return d.simple(ctx, http.MethodPost, "/containers/"+url.PathEscape(name)+"/stop?t=30", nil, http.StatusNoContent, http.StatusNotModified)
}
func (d *dockerAPI) RenameContainer(ctx context.Context, name, replacement string) error {
	return d.simple(ctx, http.MethodPost, "/containers/"+url.PathEscape(name)+"/rename?name="+url.QueryEscape(replacement), nil, http.StatusNoContent)
}
func (d *dockerAPI) CreateContainer(ctx context.Context, name string, request createContainerRequest) error {
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	return d.simple(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(name), raw, http.StatusCreated)
}
func (d *dockerAPI) StartContainer(ctx context.Context, name string) error {
	return d.simple(ctx, http.MethodPost, "/containers/"+url.PathEscape(name)+"/start", nil, http.StatusNoContent, http.StatusNotModified)
}
func (d *dockerAPI) RemoveContainer(ctx context.Context, name string) error {
	return d.simple(ctx, http.MethodDelete, "/containers/"+url.PathEscape(name)+"?v=false&link=false&force=false", nil, http.StatusNoContent)
}

func (d *dockerAPI) simple(ctx context.Context, method, path string, body []byte, accepted ...int) error {
	response, err := d.request(ctx, method, path, body)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	for _, status := range accepted {
		if response.StatusCode == status {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 32<<10))
			return nil
		}
	}
	return dockerResponseError(response)
}

func (d *dockerAPI) request(ctx context.Context, method, path string, body []byte) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	return d.client.Do(request)
}

func dockerResponseError(response *http.Response) error {
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 32<<10))
	if response.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: HTTP 404", errDockerNotFound)
	}
	return fmt.Errorf("docker API returned HTTP %d", response.StatusCode)
}
