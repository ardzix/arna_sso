// SSO release source of truth. Uses the already approved manager and SSH identity.
// Secrets remain in immutable Swarm secrets, never copied into Docker builds.
pipeline {
    agent any
    options { timestamps(); timeout(time: 60, unit: 'MINUTES'); disableConcurrentBuilds(); buildDiscarder(logRotator(numToKeepStr: '20')) }
    parameters {
        booleanParam(name: 'USE_DOCKER_CLOUD', defaultValue: true, description: 'Build on the approved Arnatech Cloud builder and test before registry publication')
        booleanParam(name: 'DEPLOY', defaultValue: false, description: 'Roll the tested main artifact after the migration gate')
    }
    stages {
        stage('Checkout approved source') {
            steps {
                deleteDir()
                git branch: 'main', url: 'https://github.com/ardzix/arna_sso.git'
                sh 'git diff --exit-code; git rev-parse HEAD > release-commit.txt; command -v ssh; command -v scp'
            }
        }
        stage('Test and publish exact artifact') {
            steps {
                withCredentials([sshUserPrivateKey(credentialsId: 'stag-arnatech-sa-01', keyFileVariable: 'SSO_SSH_KEY')]) {
                    sh '''
                        set -eu
                        set +x
                        SSO_KNOWN_HOSTS="deploy/ssh_known_hosts"
                        test -s "$SSO_KNOWN_HOSTS"
                        ssh -i "$SSO_SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$SSO_KNOWN_HOSTS" -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=15 root@arnatech.id 'mkdir -p /root/arnatech-releases; chmod 700 /root/arnatech-releases'
                        scp -i "$SSO_SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$SSO_KNOWN_HOSTS" -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=15 deploy/release.py root@arnatech.id:/root/arnatech-releases/sso-release-entry.py
                        USE_CLOUD=0
                        if [ "$USE_DOCKER_CLOUD" = true ]; then USE_CLOUD=1; fi
                        ssh -i "$SSO_SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$SSO_KNOWN_HOSTS" -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=15 root@arnatech.id env "SSO_USE_DOCKER_CLOUD=$USE_CLOUD" python3 /root/arnatech-releases/sso-release-entry.py build "$(cat release-commit.txt)"
                    '''
                }
            }
        }
        stage('Migrate, roll and verify') {
            when { expression { params.DEPLOY } }
            steps {
                withCredentials([sshUserPrivateKey(credentialsId: 'stag-arnatech-sa-01', keyFileVariable: 'SSO_SSH_KEY')]) {
                    sh '''
                        set -eu
                        set +x
                        SSO_KNOWN_HOSTS="deploy/ssh_known_hosts"
                        test -s "$SSO_KNOWN_HOSTS"
                        ssh -i "$SSO_SSH_KEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$SSO_KNOWN_HOSTS" -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=15 root@arnatech.id python3 /root/arnatech-releases/sso-release-entry.py roll "$(cat release-commit.txt)"
                    '''
                }
            }
        }
    }
}
