#!/bin/bash

echo "This script will build and test the release tarball, send it to infradead,"
echo "and create tags and a release at gitlab hosting it as well"
echo "It will use your ssh keys, gpg key, virtme-ng (vng), glab and a gitlab token"
echo "(entered or read from ~/.gitlab-token)"
echo ""
echo "The gitlab token must be a fine-grained token with the permissions:"
echo "  Project Features"
echo "    Release: Create, Read"
echo "  Repository"
echo "    Repository Tag: Create, Read"
echo "  Packages and Registry"
echo "    Package: Create, Read, Update"
echo ""
echo "Press enter to continue..."
read

if test -z "$1";then
	echo "usage: $0 [VERSION]"
	echo "No version was specified"
	exit 1
fi

echo -n "Enter the gitlab token (empty to read ~/.gitlab-token): "
read -s TOKEN
echo ""
if test -z "$TOKEN";then
	if ! test -f ~/.gitlab-token;then
		echo "Cannot find ~/.gitlab-token"
		exit 1
	fi
	TOKEN=$(cat ~/.gitlab-token)
fi

PROJECT=473862
REPO=openconnect/ocserv
version=$1

meson_version=$(sed -n "s/^[[:space:]]*version[[:space:]]*:[[:space:]]*'\([^']*\)'.*/\1/p" meson.build|head -1)
if test "$meson_version" != "$version";then
	echo "Version in meson.build ($meson_version) does not match $version"
	exit 1
fi

file=ocserv-${version}.tar.xz

echo "Creating $file with 'meson dist' and running its test suite under vng"
echo "Press enter to continue or type skip to skip..."
read s
if test "$s" != "s" && test "$s" != "skip";then
	if ! git diff --quiet HEAD;then
		echo "The working tree has uncommitted changes; meson dist only packages HEAD"
		exit 1
	fi
	set -e
	workdir=$(mktemp -d)
	trap 'rm -rf "$workdir"' EXIT
	meson setup "$workdir/build"
	meson dist -C "$workdir/build" --no-tests --formats xztar
	cp "$workdir/build/meson-dist/$file" .
	mkdir "$workdir/src"
	tar -xJf "$file" -C "$workdir/src"
	# Tests the tree as shipped in the tarball, not the git checkout
	LOG_DIR="$PWD/vng-logs" \
		"$workdir/src/ocserv-${version}/contrib/run-test-suite-vng.sh" --no-install
	rm -rf "$workdir"
	trap - EXIT
	set +e
fi

echo "Signing $file and uploading it to infradead"
echo "Press enter to continue or type skip to skip..."
read s

if test "$s" != "s" && test "$s" != "skip";then
	if ! test -f "$file";then
		echo "Cannot find $file"
		exit 1
	fi
	set -e
	gpg --sign --detach ${file}
	scp ${file} ${file}.sig casper.infradead.org:/var/ftp/pub/ocserv/
	set +e
fi

echo "Creating tag $version and gitlab release"
echo "Press enter to continue or type skip to skip..."
read s
if test "$s" != "s" && test "$s" != "skip";then
	git tag -s ${version} -m "Released ${version}"
	git push origin ${version}
fi

echo "Creating gitlab $version release with $file and $file.sig"
echo "(uploaded to the gitlab package registry and linked to infradead)"
echo "Press enter to continue or type skip to skip..."
read s

if test "$s" != "s" && test "$s" != "skip";then
	for f in "$file" "$file.sig";do
		if ! test -f "$f";then
			echo "Cannot find $f"
			exit 1
		fi
	done

	line=$(grep -n "Version ${version}" NEWS|cut -d ':' -f 1)
	test -z "$line" && exit 1

	stopline="$(head -n 100 NEWS|tail -n $((100-$line))|grep -n Version|head -1|cut -d ':' -f 1)"
	test -z "$stopline" && exit 1

	set -e
	notes=$(mktemp)
	head -n 100 NEWS|tail -n +$((1+$line))|head -n $(($stopline-1)) >"$notes"

	export GITLAB_TOKEN="$TOKEN"
	milestone_opt=""
	if glab api "projects/${PROJECT}/milestones?title=${version}&include_ancestors=true" 2>/dev/null | \
	   grep -Eq "\"title\": *\"${version//./\\.}\"";then
		echo "Milestone $version will be linked to release"
		milestone_opt="--milestone=${version}"
	else
		echo "No matching milestones"
	fi

	infradead=https://www.infradead.org/ocserv/download
	links='[{"name": "Tarball (infradead)", "url": "'${infradead}/${file}'", "link_type": "package"},
		{"name": "PGP signature (infradead)", "url": "'${infradead}/${file}.sig'", "link_type": "other"}]'

	glab release create "$version" -R "$REPO" --name "$version" --notes-file "$notes" \
	     $milestone_opt --use-package-registry --package-name ocserv \
	     --assets-links="$links" \
	     "$file#Tarball#package" "$file.sig#PGP signature#other"
	rm -f "$notes"
	set +e
fi

echo ""
echo "release is ready: https://gitlab.com/openconnect/ocserv/-/releases"

exit 0
