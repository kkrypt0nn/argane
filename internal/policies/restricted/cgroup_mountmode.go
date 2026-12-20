package restricted

import (
	"github.com/kkrypt0nn/argane/internal/rule"
	"github.com/kkrypt0nn/argane/internal/util"
	corev1 "k8s.io/api/core/v1"
)

type CgroupMountModeRule struct{}

func (r CgroupMountModeRule) ID() string {
	return "pss:restricted:cgroup_mountmode"
}

func (r CgroupMountModeRule) MarkdownDescription() string {
	return `Ensures that containers have no write access to its own cgroup subtree.

Allowed values:

- ` + "`ReadOnly`" + `
- undefined/nil

The rule checks the following fields:

- ` + "`spec.containers[*].securityContext.cgroupOptions.mountMode`" + `
- ` + "`spec.initContainers[*].securityContext.cgroupOptions.mountMode`" + `
- ` + "`spec.ephemeralContainers[*].securityContext.cgroupOptions.mountMode`"
}

func (r CgroupMountModeRule) Evaluate(podSpec *corev1.PodSpec) ([]rule.Violation, error) {
	var violations []rule.Violation

	r.checkContainers(&violations, podSpec.Containers, "spec.containers")
	r.checkContainers(&violations, podSpec.InitContainers, "spec.initContainers")
	r.checkEphemeralContainers(&violations, podSpec.EphemeralContainers, "spec.ephemeralContainers")

	return violations, nil
}

func (r CgroupMountModeRule) check(base string, mountMode *corev1.CgroupMountMode) []rule.Violation {
	var violations []rule.Violation

	if mountMode == nil || *mountMode == corev1.CgroupMountModeReadOnly {
		return nil
	}

	violations = append(violations, rule.Violation{
		RuleID:  r.ID(),
		Message: "Cgroup mount mode must be set as 'ReadOnly' or unset",
		Field:   base + ".mountMode",
	})

	return violations
}

func (r CgroupMountModeRule) checkContainers(
	violations *[]rule.Violation,
	containers []corev1.Container,
	base string,
) {
	for i, c := range containers {
		if c.SecurityContext == nil || c.SecurityContext.CgroupOptions == nil {
			continue
		}

		path := util.FieldPath(base, i, "securityContext.cgroupOptions")
		util.AppendViolations(
			violations,
			r.check(
				path,
				c.SecurityContext.CgroupOptions.MountMode,
			),
		)
	}
}

func (r CgroupMountModeRule) checkEphemeralContainers(
	violations *[]rule.Violation,
	containers []corev1.EphemeralContainer,
	base string,
) {
	for i, c := range containers {
		if c.SecurityContext == nil || c.SecurityContext.CgroupOptions == nil {
			continue
		}

		path := util.FieldPath(base, i, "securityContext.cgroupOptions")
		util.AppendViolations(
			violations,
			r.check(
				path,
				c.SecurityContext.CgroupOptions.MountMode,
			),
		)
	}
}
