from setuptools import setup, find_packages

setup(
    name="slackware-toolbox",
    version="0.2.0",
    packages=find_packages(),
    entry_points={
        'console_scripts': [
            'slackware-toolbox=slackware_toolbox.__main__:main',
        ],
    },
    include_package_data=True,
    package_data={
        'slackware_toolbox': ['data/scripts/*.sh'],
    },
    install_requires=[
        # Tkinter is standard lib, so no strict requirement here usually, 
        # but we can list requests or others if we added them.
        # For now, no external deps.
    ],
    author="Antigravity",
    description="A GUI Toolbox for Slackware Linux",
)
