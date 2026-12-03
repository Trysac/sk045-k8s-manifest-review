# Minimal patches

Show only the fields to add, nested like the original so it can be merged by hand or with a strategic merge.

```yaml
spec:
  template:
    spec:
      containers:
        - name: app
          resources:
            requests: {cpu: 100m, memory: 128Mi}
            limits: {memory: 256Mi}
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
```

Containers are matched by `name`. Sizes, probe paths and ports are placeholders: tell the user to confirm them.
For a Pod, nest under `spec`; for a CronJob, under `spec.jobTemplate.spec.template.spec`.
